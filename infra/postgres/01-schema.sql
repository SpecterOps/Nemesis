CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
-- Hasura refuses to start without pgcrypto, and its role may not create extensions
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-----------------------
-- LOGIN ROLES
-----------------------
-- Every object below is owned by nemesis, and no service logs in as it: each logs in as its own role, granted only
-- what its code does (WHO MAY DO WHAT, at the end of this file; docs/database_roles.md has the matrix and the reasons).
-- The roles have no password here (so they can't log in): 04-api-password.sh sets each from
-- NEMESIS_<NAME>_DB_PASSWORD. On Amazon RDS common.db_bootstrap creates them first, with rds_iam and no password.
-- postgres-exporter's and PgBouncer's roles exist only with the bundled server (03-bundled.sh).
DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY[
        'nemesis_web', 'nemesis_api', 'nemesis_enrichment', 'nemesis_conversion', 'nemesis_decompiler',
        'nemesis_housekeeping', 'nemesis_agents', 'nemesis_alerting', 'nemesis_hasura', 'nemesis_litellm',
        'nemesis_phoenix', 'nemesis_dapr'
    ] LOOP
        IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE USER %I', r);
        END IF;
    END LOOP;
END
$$;

-- Only the roles granted CONNECT below reach this database (not LiteLLM's and Phoenix's), and only nemesis creates
-- objects in it: no role may create a schema, a temporary table or anything in public, and only the roles granted
-- USAGE at the end of this file may use public.
REVOKE ALL ON DATABASE enrichment FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE enrichment TO nemesis_web, nemesis_api, nemesis_enrichment, nemesis_conversion,
    nemesis_decompiler, nemesis_housekeeping, nemesis_agents, nemesis_alerting, nemesis_hasura, nemesis_dapr;

-- Hasura's metadata (hdb_catalog), which it fills in itself at its first start: the schema is its role's, so Hasura
-- needs no right to create anything in the database. nemesis is a member of nemesis_hasura only to make it (on RDS
-- common.db_bootstrap grants it).
CREATE SCHEMA IF NOT EXISTS hdb_catalog AUTHORIZATION nemesis_hasura;

-----------------------
-- PROJECTS
-----------------------
-- An engagement. Every file, and everything derived from it, belongs to one project, and a user sees a project's
-- data only through the grants they hold in it (see AUTHENTICATION AND AUTHORIZATION at the end of this file). A
-- project is created before data is submitted to it. Its id is what every row, object key, token and message refers
-- to; its name is a label for people, unique whatever the case, and can be changed.
--
-- The project owns the lifetime of its data: no row or object carries a date of its own. A project is worked on
-- until ends_at, then kept for raw_retention_days, after which housekeeping expunges its data. Data of a kind that
-- is declared as retained (anonymized or metadata only) stays until retained_retention_days after ends_at. Moving
-- ends_at moves both dates, for everything the project holds.
CREATE TABLE IF NOT EXISTS projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL CHECK (btrim(name) <> '' AND name = btrim(name)),
    description TEXT NOT NULL DEFAULT '',
    starts_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ends_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (CURRENT_TIMESTAMP + INTERVAL '90 days'),
    raw_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (raw_retention_days >= 0),
    retained_retention_days INTEGER NOT NULL DEFAULT 365,
    -- Only what can't be undone is stored: whether a project has ended is read from ends_at (see project_lifecycle).
    -- Once it leaves 'active' the project takes no data and its dates for raw data no longer change.
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN (
        'active', 'expunging_raw', 'raw_expunged', 'expunging_retained', 'expunged'
    )),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (ends_at > starts_at),
    CHECK (retained_retention_days >= raw_retention_days)
);
-- Fixed when the project is created: when it was created, and how long its retained data is kept after its end
CREATE OR REPLACE FUNCTION projects_keep_fixed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.retained_retention_days IS DISTINCT FROM OLD.retained_retention_days THEN
        RAISE EXCEPTION 'A project''s creation date and retained-data retention do not change'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS projects_keep_fixed ON projects;
CREATE TRIGGER projects_keep_fixed BEFORE UPDATE ON projects FOR EACH ROW EXECUTE FUNCTION projects_keep_fixed();
-- 'Alpha' and 'alpha' would be told apart everywhere but by the people using them
CREATE UNIQUE INDEX IF NOT EXISTS idx_projects_name_lower ON projects (lower(name));
-- A new deployment starts with one project to work in (only when the database is created: a deleted one stays gone).
-- Its id is random, like every project's: nothing outside the deployment can know it in advance.
INSERT INTO projects (name, description) VALUES ('default', 'Created when Nemesis was installed.') ON CONFLICT DO NOTHING;

-- A project with the dates and the phase that follow from its end date. phase is 'active' until ends_at, then
-- 'retention' until housekeeping claims the project for expunging, then the stored state. security_invoker: the
-- caller sees the projects they see in the table.
CREATE OR REPLACE VIEW project_lifecycle WITH (security_invoker = true) AS
SELECT p.*,
       p.ends_at + make_interval(days => p.raw_retention_days) AS raw_expunge_at,
       p.ends_at + make_interval(days => p.retained_retention_days) AS retained_expunge_at,
       CASE WHEN p.state <> 'active' THEN p.state
            WHEN now() >= p.ends_at THEN 'retention'
            ELSE 'active' END AS phase
FROM projects p;


-----------------------
-- FILES
-----------------------
CREATE TABLE IF NOT EXISTS files (
    object_id UUID PRIMARY KEY,
    agent_id VARCHAR(255) NOT NULL,
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project_id UUID NOT NULL REFERENCES projects(id),
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    path TEXT NOT NULL,
    originating_object_id UUID,
    originating_container_id UUID, -- for large container processing
    nesting_level INTEGER,
    file_creation_time TIMESTAMP WITH TIME ZONE,
    file_access_time TIMESTAMP WITH TIME ZONE,
    file_modification_time TIMESTAMP WITH TIME ZONE,
    security_info JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);


-----------------------
-- ENRICHED FILES
-----------------------
CREATE TABLE IF NOT EXISTS files_enriched (
    object_id UUID PRIMARY KEY,
    agent_id VARCHAR(255) NOT NULL,
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project_id UUID NOT NULL REFERENCES projects(id),
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    path TEXT NOT NULL,
    file_name TEXT NOT NULL,                       -- archive member names have no length limit (audit #78)
    extension VARCHAR(50),
    size BIGINT NOT NULL,
    magic_type TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    is_plaintext BOOLEAN NOT NULL,
    is_container BOOLEAN NOT NULL,
    originating_object_id UUID,
    originating_container_id UUID, -- for large container processing
    nesting_level INTEGER,
    file_creation_time TIMESTAMP WITH TIME ZONE,
    file_access_time TIMESTAMP WITH TIME ZONE,
    file_modification_time TIMESTAMP WITH TIME ZONE,
    security_info JSONB,
    hashes JSONB NOT NULL,
    file_tags TEXT[] DEFAULT '{}',
    -- Number of findings for this file, kept current by the findings_count triggers on findings. GraphQL serves
    -- it as findings_count, only to those who may list the file's findings (files_enriched_findings_count)
    findings_total INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS enrichments (
    enrichment_id BIGSERIAL PRIMARY KEY,
    object_id UUID NOT NULL,
    -- The file's project, copied by the set_project trigger: every row of project data names its project
    project_id UUID NOT NULL REFERENCES projects(id),
    module_name VARCHAR(255) NOT NULL,
    result_data JSONB NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS transforms (
    transform_id BIGSERIAL PRIMARY KEY,
    object_id UUID NOT NULL,
    -- The file's project, copied by the set_project trigger: every row of project data names its project
    project_id UUID NOT NULL REFERENCES projects(id),
    type VARCHAR(255) NOT NULL,
    transform_object_id UUID NOT NULL,
    metadata JSONB,
    -- The module or service that made it; its next run for the same file replaces its transforms (no duplicates)
    module_name VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS file_tags (
    tag_name VARCHAR(255) PRIMARY KEY
);

-- findings are a bit further down

CREATE TABLE IF NOT EXISTS files_view_history (
    id BIGSERIAL PRIMARY KEY,
    object_id UUID NOT NULL,
    -- The file's project, copied by the set_project trigger: every row of project data names its project
    project_id UUID NOT NULL REFERENCES projects(id),
    username VARCHAR(255) NOT NULL,
    automated BOOLEAN,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS files_feedback (
    object_id UUID PRIMARY KEY,
    -- The file's project, copied by the set_project trigger: every row of project data names its project
    project_id UUID NOT NULL REFERENCES projects(id),
    username VARCHAR(255), -- last person who left the feedback
    automated BOOLEAN,
    missing_parser BOOLEAN,
    missing_file_viewer BOOLEAN,
    sensitive_info_not_detected BOOLEAN,
    comments TEXT,
    alert_sent BOOLEAN DEFAULT false,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE
);


-----------------------
-- MCP ACTIONS
-----------------------
-- Every write an MCP client asks for (docs/mcp.md, "Write tools and approval"), whatever became of it: run at once,
-- queued for a person to approve or reject, or refused. The caller is copied onto the row (who, with which kind of
-- credential and its project limit, through which client), with the one project everything the call names is in.
-- Only web-api's MCP server (web_api/mcp/actions.py) writes it, as nemesis_web, with the caller and project filters in
-- its own queries; the agents read whether a run's actions were decided, and housekeeping clears old content. No
-- other role is granted anything on it (WHO MAY DO WHAT, at the end of this file), and it is not tracked in Hasura.
-- Project data like the rest (the arguments hold what the caller wrote about the project's files): deleted with the
-- project's raw data, after the triage entries that point at it (findings_triage_history.action_id), and closed with
-- the project. Its other ids (user, file, finding) are a record, not foreign keys: like the usernames in
-- findings_triage_history, they outlive what they name. The one exception is agent_run_id, which points at the agent
-- run that asked (agent_runs, below) and is cleared when that run is deleted. Housekeeping strips a decided action's
-- content DEFAULT_EXPIRATION_DAYS after the decision (arguments, summary, note, result, error, downstream_ref) and
-- keeps the rest as the audit trail: content_expired_at says when.
CREATE TABLE IF NOT EXISTS mcp_actions (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    tool_name VARCHAR(64) NOT NULL CHECK (btrim(tool_name) <> ''),
    arguments JSONB NOT NULL,  -- as validated; secret ones are removed once the action is over
    summary TEXT NOT NULL,  -- one line for the approval page, written by the tool
    user_id UUID NOT NULL,
    username VARCHAR(255) NOT NULL,
    principal_kind VARCHAR(16) NOT NULL CHECK (principal_kind IN ('user', 'service')),
    credential_kind VARCHAR(16) NOT NULL CHECK (credential_kind IN ('session', 'api', 'delegated', 'cli', 'external')),
    token_project_ids UUID[],  -- the credential's project limit (NULL: none), applied again when an approved action runs
    client_label VARCHAR(64),  -- X-Nemesis-Client: the client's own label, for the record only
    agent_name VARCHAR(255),  -- set for an agent run (from its run's row; its writes are counted per agent)
    agent_run_id UUID,  -- references agent_runs(id) ON DELETE SET NULL (added below, after that table)
    project_id UUID NOT NULL REFERENCES projects(id),
    policy VARCHAR(16) NOT NULL CHECK (policy IN ('auto', 'approve', 'deny')),
    status VARCHAR(16) NOT NULL CHECK (status IN (
        'pending', 'awaiting_upload', 'executed', 'failed', 'rejected', 'expired', 'denied'
    )),
    -- Who approved or rejected it, from their sign-in. A pending action with decided_at set was approved and is
    -- running: approval claims it so, and only one approval can
    decided_by_user_id UUID,
    decided_by VARCHAR(255),
    decided_at TIMESTAMP WITH TIME ZONE,
    decision_note TEXT,
    executed_at TIMESTAMP WITH TIME ZONE,
    result JSONB,
    error TEXT,
    downstream_ref JSONB,  -- what the action started, for get_action to follow
    expires_at TIMESTAMP WITH TIME ZONE,  -- a pending action not decided by then expires (MCP_ACTION_TTL_HOURS)
    upload_token_hash CHAR(64),  -- an upload's single-use token (SHA-256), while the action is awaiting_upload
    -- When housekeeping cleared the content of this decided action (NULL: never). The summary then reads '[expired]'
    content_expired_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_mcp_actions_status_created ON mcp_actions (status, created_at);
CREATE INDEX IF NOT EXISTS idx_mcp_actions_user_status ON mcp_actions (user_id, status);
CREATE INDEX IF NOT EXISTS idx_mcp_actions_agent_run ON mcp_actions (agent_run_id);
-- The upload route finds its action by the token's hash. Unique: a token is 256 random bits, so two live ones sharing a
-- hash can only be a bug, and the database refuses it.
CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_actions_upload_token ON mcp_actions (upload_token_hash)
    WHERE upload_token_hash IS NOT NULL;


-----------------------
-- FINDINGS
-----------------------
CREATE TABLE IF NOT EXISTS findings (
    finding_id BIGSERIAL PRIMARY KEY,
    finding_name VARCHAR(255) NOT NULL,
    category VARCHAR(255) NOT NULL CHECK (category IN (
        'credential', 'extracted_hash', 'extracted_data', 'vulnerability', 'yara_match', 'pii', 'misc', 'informational'
    )),
    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 10),
    object_id UUID NOT NULL,
    -- The file's project, copied by the set_project trigger: every row of project data names its project
    project_id UUID NOT NULL REFERENCES projects(id),
    origin_type VARCHAR(255) NOT NULL CHECK (origin_type IN ('enrichment_module', 'ai_agent', 'manual')),
    origin_name VARCHAR(255) NOT NULL,
    raw_data JSONB NOT NULL,
    data JSONB NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    -- Latest findings_triage_history entry, denormalized and kept current by the
    -- findings_triage_history_set_latest trigger so list filters/sorts don't join the history
    triage_id BIGINT,
    -- NULL until the finding is first triaged
    triage_value VARCHAR(255) CHECK (triage_value IN ('true_positive', 'false_positive', 'needs_review', 'not_triaged', 'error')),
    triage_automated BOOLEAN,
    -- When an alert was sent (or handed to LLM triage) for this finding; alerting claims findings with this NULL, so
    -- each one is alerted once however often its results are replayed or redelivered (audit #84)
    alerted_at TIMESTAMP WITH TIME ZONE,
    -- When alerting claimed the alert a cancelled LLM triage run released for this finding, so it is sent once however
    -- often FindingTriageCancelled is redelivered or however many alerting replicas run (alerting.claim_untriaged_finding)
    triage_release_alerted_at TIMESTAMP WITH TIME ZONE,
    -- Copy of files_enriched.path (findings_set_file_path / files_enriched_propagate_path triggers) so
    -- the Findings list can sort and search by path without joining files_enriched
    file_path TEXT
);

CREATE TABLE IF NOT EXISTS findings_triage_history (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL,
    -- The finding's project, copied by the set_project trigger
    project_id UUID NOT NULL REFERENCES projects(id),
    username VARCHAR(255) NOT NULL,
    automated BOOLEAN,
    value VARCHAR(255) NOT NULL CHECK (value IN ('true_positive', 'false_positive', 'needs_review', 'not_triaged', 'error')),
    explanation VARCHAR(5000),
    confidence REAL,
    true_positive_context VARCHAR(5000),
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    -- The MCP action that wrote this entry (NULL: written in the web interface, through the API or by a built-in
    -- agent). Kept as long as the entry is: an action an entry points at can't be deleted
    action_id BIGINT REFERENCES mcp_actions(id),
    -- When alerting claimed this LLM triage (automated) entry to alert on it, so each is alerted once
    -- (alerting.claim_triaged_findings below)
    alerted_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_findings_triage_history_unalerted ON findings_triage_history (id)
    WHERE automated AND alerted_at IS NULL;


-- Add foreign key constraints if they don't exist
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_files_view_history_object_id') THEN
        ALTER TABLE files_view_history
        ADD CONSTRAINT fk_files_view_history_object_id
        FOREIGN KEY (object_id)
        REFERENCES files_enriched(object_id)
        ON DELETE CASCADE;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_findings_triage_id') THEN
        ALTER TABLE findings
        ADD CONSTRAINT fk_findings_triage_id
        FOREIGN KEY (triage_id)
        REFERENCES findings_triage_history(id);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_findings_object_id') THEN
        ALTER TABLE findings
        ADD CONSTRAINT fk_findings_object_id
        FOREIGN KEY (object_id)
        REFERENCES files_enriched(object_id)
        ON DELETE CASCADE;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_findings_triage_history_finding_id') THEN
        ALTER TABLE findings_triage_history
        ADD CONSTRAINT fk_findings_triage_history_finding_id
        FOREIGN KEY (finding_id)
        REFERENCES findings(finding_id)
        ON DELETE CASCADE;
    END IF;
END $$;


-- Create indexes if they don't exist
CREATE INDEX IF NOT EXISTS idx_files_enriched_agent_id ON files_enriched(agent_id);
CREATE INDEX IF NOT EXISTS idx_files_enriched_hashes ON files_enriched USING GIN (hashes);
CREATE INDEX IF NOT EXISTS idx_files_enriched_path_trgm ON files_enriched USING gist (path gist_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_findings_data_gin ON findings USING GIN (data);
CREATE INDEX IF NOT EXISTS idx_files_view_history_username ON files_view_history(username);
CREATE INDEX IF NOT EXISTS idx_files_view_history_composite ON files_view_history(object_id, username, timestamp);

-- Performance indexes for findings and workflow tracking
-- Used by GraphQL subscription ordering (FindingsList.jsx: order_by created_at desc)
CREATE INDEX IF NOT EXISTS idx_findings_created_at ON findings(created_at DESC);
-- Used by publish_findings.py for alert generation queries
CREATE INDEX IF NOT EXISTS idx_findings_object_id ON findings(object_id);
-- The same finding (same file, origin, name and raw data) is stored once: inserts use ON CONFLICT DO NOTHING, so a
-- replayed activity or a redelivered result doesn't duplicate findings, their triage or their alerts (audit #84)
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_dedup ON findings(object_id, origin_name, finding_name, md5(raw_data::text));
-- Composite index for finding triage history joins (finding_triage_histories with order_by timestamp)
CREATE INDEX IF NOT EXISTS idx_findings_triage_history_composite ON findings_triage_history(finding_id, timestamp DESC);

-- Files / Findings list pages (server-side sort + pagination). Each sort index ends with the
-- primary key the UI uses as tie-breaker so one index scan returns a page in order.
-- Files default sort (timestamp desc): first page of 1M files 217ms -> 1ms
CREATE INDEX IF NOT EXISTS idx_files_enriched_timestamp ON files_enriched(timestamp, object_id);
-- Files list change signal (live subscription on max(created_at)): 150ms count -> 0.2ms
CREATE INDEX IF NOT EXISTS idx_files_enriched_created_at ON files_enriched(created_at);
-- Findings sorts: first page of 300k findings ~550ms -> 20-50ms
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity, finding_id);
CREATE INDEX IF NOT EXISTS idx_findings_finding_name ON findings(finding_name, finding_id);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category, finding_id);
CREATE INDEX IF NOT EXISTS idx_findings_origin_name ON findings(origin_name, finding_id);
CREATE INDEX IF NOT EXISTS idx_findings_triage_value ON findings(triage_value, finding_id);
-- Findings "file path" sort on the denormalized path (was a join sort: ~7s at 300k findings)
CREATE INDEX IF NOT EXISTS idx_findings_file_path ON findings(file_path, finding_id);
-- Files "findings" sort on the trigger-maintained count (was a per-file aggregate sort: ~11s at 1M files)
CREATE INDEX IF NOT EXISTS idx_files_enriched_findings_count ON files_enriched(findings_total, object_id);

-- Keep findings.triage_id/triage_value/triage_automated pointing at the newest triage entry, whoever
-- writes it (UI, agents service, API)
CREATE OR REPLACE FUNCTION set_finding_latest_triage() RETURNS TRIGGER AS $$
BEGIN
    UPDATE findings
    SET triage_id = NEW.id, triage_value = NEW.value, triage_automated = COALESCE(NEW.automated, FALSE)
    WHERE finding_id = NEW.finding_id AND (triage_id IS NULL OR triage_id < NEW.id);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE TRIGGER findings_triage_history_set_latest
    AFTER INSERT ON findings_triage_history
    FOR EACH ROW EXECUTE FUNCTION set_finding_latest_triage();

-- Keep findings.file_path equal to the file's path
CREATE OR REPLACE FUNCTION set_finding_file_path() RETURNS TRIGGER AS $$
BEGIN
    SELECT path INTO NEW.file_path FROM files_enriched WHERE object_id = NEW.object_id;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE TRIGGER findings_set_file_path
    BEFORE INSERT OR UPDATE OF object_id ON findings
    FOR EACH ROW EXECUTE FUNCTION set_finding_file_path();

CREATE OR REPLACE FUNCTION propagate_file_path_to_findings() RETURNS TRIGGER AS $$
BEGIN
    UPDATE findings SET file_path = NEW.path WHERE object_id = NEW.object_id;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE TRIGGER files_enriched_propagate_path
    AFTER UPDATE OF path ON files_enriched
    FOR EACH ROW WHEN (OLD.path IS DISTINCT FROM NEW.path)
    EXECUTE FUNCTION propagate_file_path_to_findings();

-- Keep files_enriched.findings_total in step with the findings rows for each file
CREATE OR REPLACE FUNCTION update_file_findings_count() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        UPDATE files_enriched SET findings_total = findings_total + 1 WHERE object_id = NEW.object_id;
    END IF;
    IF TG_OP IN ('DELETE', 'UPDATE') THEN
        UPDATE files_enriched SET findings_total = findings_total - 1 WHERE object_id = OLD.object_id;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE TRIGGER findings_count_insert_delete
    AFTER INSERT OR DELETE ON findings
    FOR EACH ROW EXECUTE FUNCTION update_file_findings_count();

CREATE OR REPLACE TRIGGER findings_count_object_id_update
    AFTER UPDATE OF object_id ON findings
    FOR EACH ROW WHEN (OLD.object_id IS DISTINCT FROM NEW.object_id)
    EXECUTE FUNCTION update_file_findings_count();

-- A file's number of findings as GraphQL serves it (Hasura's computed field files_enriched.findings_count): NULL
-- unless the caller may list findings in the file's project. Files are read with files:List, findings with
-- findings:List: without this, the count would tell a user who may list files but not findings which files have
-- them. x-hasura-findings-projects is set by web-api's authentication hook (the projects of the request where the
-- caller holds findings:List). A single expression, so the planner inlines it: no call per row when sorting or
-- filtering on it.
CREATE OR REPLACE FUNCTION public.files_enriched_findings_count(file files_enriched, hasura_session json)
RETURNS integer
STABLE
LANGUAGE sql
AS $$
    SELECT CASE
        WHEN hasura_session ->> 'x-hasura-role' = 'admin'
          OR file.project_id = ANY ((hasura_session ->> 'x-hasura-findings-projects')::uuid[])
        THEN file.findings_total
    END
$$;


-----------------------
-- AGENTS
-----------------------
-- The agents runtime (projects/agents): agents defined as data, and a record of every run, which is also the queue
-- the runtime's workers claim from. Only the runtime (nemesis_agents) writes these tables; housekeeping deletes old
-- rows, and a project's runs and batches with the project, and web-api reads the definitions. No other role is granted
-- anything on them (WHO MAY DO WHAT, at the end of this file) and Hasura does not track them: they hold model input and
-- output of every project.

-- One agent. Built-in rows are seeded from the runtime's own definitions; on start, a built-in row nobody has edited
-- (updated_by NULL) takes the current seed, and an edited one is kept.
CREATE TABLE IF NOT EXISTS agent_definitions (
    name VARCHAR(64) PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9_-]*$'),  -- a slug: agent_runs.agent_name, agent:<name>
    display_name VARCHAR(255) NOT NULL CHECK (btrim(display_name) <> ''),
    description TEXT NOT NULL DEFAULT '',
    -- Username of the auth.users service account (kind 'service') that triggered runs act as. A username, not a
    -- foreign key: the runtime starts no run for an account that is missing or disabled, and its runs start only in
    -- the projects where it holds run_permission
    service_account VARCHAR(255),
    -- The tool permission whoever a run acts as needs in the run's project (a person starting it, or service_account)
    run_permission VARCHAR(64) NOT NULL DEFAULT 'assistants:RunAnalysis',
    builtin BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    paused_reason TEXT,  -- set by the circuit breaker or a spent budget; the dispatcher skips a paused agent
    system_prompt TEXT NOT NULL DEFAULT '',
    prompt_template TEXT NOT NULL DEFAULT '',  -- named placeholders only ({content}, ...), filled from the run input
    model VARCHAR(255) NOT NULL DEFAULT 'default',  -- a LiteLLM model alias
    temperature REAL CHECK (temperature >= 0),  -- NULL: the model's default
    max_output_tokens INTEGER CHECK (max_output_tokens > 0),
    input_kind VARCHAR(16) NOT NULL CHECK (input_kind IN ('object_id', 'finding_id', 'source', 'text', 'report_data')),
    input_builder VARCHAR(64) NOT NULL DEFAULT 'none',  -- a hook name (code, never stored here)
    -- The tool allowlist, [{"server": "nemesis", "tools": [...]}], and {tool: "auto" | "approve" | "deny"} for its
    -- write tools. web-api reads both (and name, enabled, input_builder, allow_auto_after_untrusted_read)
    toolsets JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(toolsets) = 'array'),
    write_policy JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(write_policy) = 'object'),
    allow_auto_after_untrusted_read BOOLEAN NOT NULL DEFAULT FALSE,
    output_schema JSONB,  -- a JSON Schema; NULL for free text
    output_handler VARCHAR(64) NOT NULL DEFAULT 'none',  -- a hook name
    -- What the `transform` handler records the output as: the transform's type and its tab's title in the file viewer.
    -- NULL: the agent's name (hyphens as underscores) and its display name
    transform_type VARCHAR(255) CHECK (transform_type ~ '^[a-z0-9][a-z0-9_]*$'),
    transform_title VARCHAR(255) CHECK (btrim(transform_title) <> ''),
    chunking JSONB NOT NULL DEFAULT '{"mode": "none"}' CHECK (jsonb_typeof(chunking) = 'object'),
    triggers JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(triggers) = 'array'),
    limits JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(limits) = 'object'),
    -- {max_budget, budget_duration}; what is left out takes the runtime's defaults
    budget JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(budget) = 'object'),
    -- When the definition's `file` trigger was added, its filters last changed or the agent was last enabled (NULL:
    -- no file trigger). Only files that arrived since take runs of it: no backlog. Kept by the
    -- agent_definitions_file_trigger_since trigger below, never written by the runtime
    file_trigger_since TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by VARCHAR(255)  -- the last editor's username; NULL: never edited (reset to default clears it)
);

-- Many runs of one agent started together by one person, in one project ("run this agent on everything in this
-- source that matches"). Its progress is counted from its runs.
CREATE TABLE IF NOT EXISTS agent_batches (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_name VARCHAR(64) NOT NULL CHECK (btrim(agent_name) <> ''),
    started_by VARCHAR(255) NOT NULL CHECK (btrim(started_by) <> ''),
    principal_user_id UUID NOT NULL,
    token_project_ids UUID[],
    project_id UUID NOT NULL REFERENCES projects(id),
    selection JSONB NOT NULL,  -- the filter or the explicit ids it was created from
    total INTEGER NOT NULL DEFAULT 0 CHECK (total >= 0),  -- runs created
    status VARCHAR(16) NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'cancelled', 'stopped')),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- One run of an agent, and the queue: a worker claims queued rows (FOR UPDATE SKIP LOCKED), owns a running one through
-- its lease (locked_by, locked_until), and spends an attempt before any model call.
-- Like mcp_actions, it names its agent and principal without foreign keys (the run keeps its snapshot when its
-- definition is deleted, and the runtime fails a run whose principal no longer resolves). Every run works in one
-- project, and is project data: it goes with the file or finding it is about and with its project; a run about
-- neither is also deleted by housekeeping DEFAULT_EXPIRATION_DAYS after it finished.
-- Deleting its batch only detaches it (batch_id NULL): each run then follows its own rule.
CREATE TABLE IF NOT EXISTS agent_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_name VARCHAR(64) NOT NULL CHECK (btrim(agent_name) <> ''),
    definition_snapshot JSONB NOT NULL,  -- the definition as it was when the run was created
    trigger_type VARCHAR(32) NOT NULL CHECK (btrim(trigger_type) <> ''),  -- manual, finding, file, action_decided, batch
    trigger_key VARCHAR(255),  -- e.g. finding:1234: one run per agent and key, whatever its outcome
    parent_run_id UUID REFERENCES agent_runs(id) ON DELETE SET NULL,  -- the run that launched it (run_agent, follow-up)
    depth INTEGER NOT NULL DEFAULT 0 CHECK (depth >= 0),
    batch_id UUID REFERENCES agent_batches(id) ON DELETE SET NULL,
    -- 'trigger', or the username of whoever started it. The run acts as principal_user_id, within token_project_ids
    -- (the project limit of the credential the starter used; NULL: none)
    started_by VARCHAR(255) NOT NULL CHECK (btrim(started_by) <> ''),
    principal_user_id UUID NOT NULL,
    token_project_ids UUID[],
    project_id UUID NOT NULL REFERENCES projects(id),  -- the project it works in (its file's or finding's)
    object_id UUID REFERENCES files_enriched(object_id) ON DELETE CASCADE,
    finding_id BIGINT REFERENCES findings(finding_id) ON DELETE CASCADE,
    input JSONB NOT NULL DEFAULT '{}',
    output JSONB,
    status VARCHAR(16) NOT NULL DEFAULT 'queued' CHECK (status IN (
        'queued', 'running', 'succeeded', 'failed', 'cancelled', 'budget_exceeded', 'skipped'
    )),
    attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 2 CHECK (max_attempts >= 1),
    priority SMALLINT NOT NULL DEFAULT 1 CHECK (priority IN (0, 1, 2)),  -- 0 a person waits, 1 trigger, 2 batch
    next_attempt_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,  -- not claimed before (retry backoff)
    locked_by VARCHAR(255),  -- the worker instance that owns a running run...
    locked_until TIMESTAMP WITH TIME ZONE,  -- ...until its lease lapses
    error_kind VARCHAR(16) CHECK (error_kind IN ('transient', 'model', 'limit', 'tool', 'internal')),
    error TEXT,
    usage JSONB NOT NULL DEFAULT '{}',  -- requests, input and output tokens, tool calls, cost
    tool_calls JSONB NOT NULL DEFAULT '[]',  -- in order, every attempt's: tool, masked arguments, ids touched, result size, action_id, attempt
    -- The not_triaged findings_triage_history entry agents.record_triage_failure wrote for this failed triage run
    -- (NULL: none), so it writes one per run. A record, not a foreign key: the entry goes with its finding
    triage_failure_id BIGINT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP WITH TIME ZONE,
    finished_at TIMESTAMP WITH TIME ZONE,
    CHECK (attempt <= max_attempts)
);
-- Layer 4 of the safeguards: a trigger creates a run for a given finding or file once
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_runs_trigger_key ON agent_runs (agent_name, trigger_key)
    WHERE trigger_key IS NOT NULL;
-- The claim: queued runs by priority, then age (next_attempt_at is checked from the index)
CREATE INDEX IF NOT EXISTS idx_agent_runs_claim ON agent_runs (priority, created_at, next_attempt_at)
    WHERE status = 'queued';
-- Recovery: running runs whose lease has lapsed
CREATE INDEX IF NOT EXISTS idx_agent_runs_lease ON agent_runs (locked_until) WHERE status = 'running';
CREATE INDEX IF NOT EXISTS idx_agent_runs_object_id ON agent_runs (object_id);
CREATE INDEX IF NOT EXISTS idx_agent_runs_finding_id ON agent_runs (finding_id);
CREATE INDEX IF NOT EXISTS idx_agent_runs_batch_id ON agent_runs (batch_id);
CREATE INDEX IF NOT EXISTS idx_agent_runs_agent_status ON agent_runs (agent_name, status);
-- ON DELETE SET NULL from a deleted parent finds its children by this
CREATE INDEX IF NOT EXISTS idx_agent_runs_parent ON agent_runs (parent_run_id) WHERE parent_run_id IS NOT NULL;

-- What each agent spent, for its budget when the runtime has one LiteLLM key for every agent. No content and no link
-- to files, so deleting data never resets an agent's spend; housekeeping trims rows older than the longest
-- budget_duration (at least 30 days), and keeps them in the "all" cleanup.
CREATE TABLE IF NOT EXISTS agent_spend (
    id BIGSERIAL PRIMARY KEY,
    agent_name VARCHAR(64) NOT NULL CHECK (btrim(agent_name) <> ''),
    run_id UUID,  -- no foreign key: it outlives the run
    cost NUMERIC NOT NULL CHECK (cost >= 0),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_agent_spend_agent_created ON agent_spend (agent_name, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_spend_created ON agent_spend (created_at);

-- The global pause switch (PUT /agents/pause): one row, shared by every replica of the runtime. While it is on, or the
-- AGENTS_PAUSED setting is set, no run is claimed and no trigger queues one; queued runs wait. No row: off.
CREATE TABLE IF NOT EXISTS agent_global_pause (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    paused BOOLEAN NOT NULL DEFAULT FALSE,
    reason TEXT,
    updated_by VARCHAR(255),  -- who last switched it
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- The LiteLLM keys the agents service made (agents/keys.py): the token of single key mode (`litellm_token`) and each
-- agent's own key with the budget it was given (`litellm_agent_key:<agent>`, JSON). Kept so that a restart reuses a
-- key, and with it the spend LiteLLM counts against it. Secrets: only nemesis_agents and the owner read them.
CREATE TABLE IF NOT EXISTS agent_litellm_keys (
    name VARCHAR(128) PRIMARY KEY CHECK (btrim(name) <> ''),
    value TEXT NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- An action outlives the run that asked for it: deleting the run clears agent_run_id
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_mcp_actions_agent_run_id') THEN
        ALTER TABLE mcp_actions
        ADD CONSTRAINT fk_mcp_actions_agent_run_id
        FOREIGN KEY (agent_run_id)
        REFERENCES agent_runs(id)
        ON DELETE SET NULL;
    END IF;
END $$;



-----------------------
-- PLAINTEXT CONTENT
-----------------------
CREATE TABLE IF NOT EXISTS plaintext_content (
    object_id UUID REFERENCES files_enriched(object_id) ON DELETE CASCADE,
    -- The file's project, copied by the set_project trigger: every row of project data names its project
    project_id UUID NOT NULL REFERENCES projects(id),
    chunk_number INTEGER,
    content TEXT,
    -- Use simple configuration to preserve all terms without stemming. < and > become spaces first: the parser
    -- would otherwise drop everything between them as markup, so nothing inside an XML/HTML tag (names, attribute
    -- values such as password="...") would be searchable. One space per character keeps character positions.
    content_vector tsvector GENERATED ALWAYS AS (to_tsvector('simple', translate(content, '<>', '  '))) STORED,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (object_id, chunk_number)
);

-- Create GIN index for full-text search
CREATE INDEX IF NOT EXISTS idx_plaintext_content_vector ON plaintext_content USING GIN (content_vector);
--- CREATE INDEX IF NOT EXISTS idx_plaintext_content_vector ON plaintext_content USING GIN (content_vector gin_trgm_ops); --- trigram-based searches, which can be useful for partial-word matching?

-----------------------
-- SEARCH VIEW
-----------------------
-- Drop any existing function/view/type
DROP FUNCTION IF EXISTS public.search_documents CASCADE;
DROP TYPE IF EXISTS public.search_result CASCADE;
DROP VIEW IF EXISTS public.document_search_results CASCADE;

-- Create the view
CREATE OR REPLACE VIEW public.document_search_results AS
SELECT
    pc.object_id,
    pc.chunk_number,
    pc.content,
    pc.content_vector,
    ef.file_name,
    ef.path,
    ef.extension,
    ef.project_id,
    ef.agent_id,
    ef.source,
    ef."timestamp"::timestamp with time zone
FROM plaintext_content pc
JOIN files_enriched ef ON pc.object_id = ef.object_id;

-- public.search_documents (full-text search over these chunks) is defined further down, after the view
-- auth.project_access that it reads.

-- compression
ALTER TABLE plaintext_content
ALTER COLUMN content SET STORAGE EXTENDED;

-- Add work_mem adjustment for text search operations
SET work_mem = '256MB';



-----------------------
-- Yara
-----------------------
-- YARA is a tool of each project (common.workspaces.YARA): a project's rules run on its files only, while the tool
-- is on for the deployment and in the project, and are read with yara:View and changed with yara:Manage there.

-- The rules a new project starts with: the rule files mounted in file enrichment (YARA_RULES_FOLDER_PATH), each rule
-- that compiles. File enrichment replaces them at every start; a project gets a copy when it is created (or, created
-- before there were any, at file enrichment's next start), and changes to the copies stay in their project.
CREATE TABLE IF NOT EXISTS yara_seed_rules (
    name VARCHAR(255) NOT NULL PRIMARY KEY,
    content TEXT NOT NULL,
    source VARCHAR(255)
);

-- A project's rules. Project data: they may name what the project looks for.
CREATE TABLE IF NOT EXISTS yara_rules (
    project_id UUID NOT NULL REFERENCES projects(id),
    name VARCHAR(255) NOT NULL,
    content TEXT NOT NULL,
    source VARCHAR(255),
    enabled BOOLEAN NOT NULL DEFAULT true,
    -- Why the rule did not compile when file enrichment last loaded the project's rules (yara-x's message, which may
    -- quote the rule); NULL when it compiled, is disabled or has not been loaded yet. Written by file enrichment only.
    compile_error TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (project_id, name)
);

-- Each project's rule set: its version, counted up by the triggers below whenever a change to its rules changes what
-- file enrichment compiles. A worker compiles a project's rules again when the version differs from the one it
-- compiled, and checks every YARA_RULESET_CHECK_SECONDS for versions whose compile status is not recorded yet
-- (checked_version), so that it shows soon after a save. seeded: the project has had its copy of yara_seed_rules.
CREATE TABLE IF NOT EXISTS yara_rulesets (
    project_id UUID NOT NULL PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    version BIGINT NOT NULL DEFAULT 0,
    checked_version BIGINT,
    seeded BOOLEAN NOT NULL DEFAULT false
);

-- Counts up the version of each project whose rules a statement inserted or deleted, or whose rules' name, content,
-- source or enabled flag it changed. Not for compile_error (written by the workers after a load: counting it would
-- make them load again forever) or updated_at, nor for statements that changed no rows (INSERT ... ON CONFLICT DO
-- NOTHING of rules that exist, an UPDATE that sets the same values).
CREATE OR REPLACE FUNCTION bump_yara_ruleset_version()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO yara_rulesets (project_id, version)
        SELECT DISTINCT project_id, 1 FROM new_rules
        ON CONFLICT (project_id) DO UPDATE SET version = yara_rulesets.version + 1;
    ELSIF TG_OP = 'DELETE' THEN
        UPDATE yara_rulesets SET version = version + 1
        WHERE project_id IN (SELECT project_id FROM old_rules);
    ELSE
        UPDATE yara_rulesets SET version = version + 1
        WHERE project_id IN (
            SELECT changed.project_id FROM (
                (SELECT project_id, name, content, source, enabled FROM new_rules
                 EXCEPT ALL SELECT project_id, name, content, source, enabled FROM old_rules)
                UNION ALL
                (SELECT project_id, name, content, source, enabled FROM old_rules
                 EXCEPT ALL SELECT project_id, name, content, source, enabled FROM new_rules)
            ) changed
        );
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE TRIGGER yara_rules_ruleset_insert
    AFTER INSERT ON yara_rules REFERENCING NEW TABLE AS new_rules
    FOR EACH STATEMENT EXECUTE FUNCTION bump_yara_ruleset_version();
CREATE OR REPLACE TRIGGER yara_rules_ruleset_update
    AFTER UPDATE ON yara_rules REFERENCING OLD TABLE AS old_rules NEW TABLE AS new_rules
    FOR EACH STATEMENT EXECUTE FUNCTION bump_yara_ruleset_version();
CREATE OR REPLACE TRIGGER yara_rules_ruleset_delete
    AFTER DELETE ON yara_rules REFERENCING OLD TABLE AS old_rules
    FOR EACH STATEMENT EXECUTE FUNCTION bump_yara_ruleset_version();

-- Copies yara_seed_rules into the projects that have not had them: project P, or (P NULL) every such project that
-- still holds its data. Nothing while there are no seed rules, so a project created before file enrichment first
-- stored them gets them later. A rule the project already has by that name is kept. Returns how many projects.
CREATE OR REPLACE FUNCTION seed_yara_rules(p uuid DEFAULT NULL) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    seeded_count integer;
BEGIN
    -- Every project has its rule set (the projects created before this function existed, such as the default one)
    INSERT INTO yara_rulesets (project_id)
    SELECT pr.id FROM projects pr WHERE p IS NULL OR pr.id = p
    ON CONFLICT (project_id) DO NOTHING;
    IF NOT EXISTS (SELECT 1 FROM yara_seed_rules) THEN
        RETURN 0;
    END IF;
    WITH todo AS (
        UPDATE yara_rulesets rs SET seeded = true
        FROM projects pr
        WHERE pr.id = rs.project_id AND pr.state = 'active' AND NOT rs.seeded AND (p IS NULL OR rs.project_id = p)
        RETURNING rs.project_id
    ), copied AS (
        INSERT INTO yara_rules (project_id, name, content, source)
        SELECT t.project_id, s.name, s.content, s.source FROM todo t CROSS JOIN yara_seed_rules s
        ON CONFLICT (project_id, name) DO NOTHING
    )
    SELECT count(*) INTO seeded_count FROM todo;
    RETURN seeded_count;
END
$$;

-- A new project starts with its rule set and a copy of the seed rules
CREATE OR REPLACE FUNCTION start_project_yara_ruleset() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    INSERT INTO yara_rulesets (project_id) VALUES (NEW.id) ON CONFLICT (project_id) DO NOTHING;
    PERFORM seed_yara_rules(NEW.id);
    RETURN NULL;
END
$$;
CREATE OR REPLACE TRIGGER start_project_yara_ruleset AFTER INSERT ON projects
    FOR EACH ROW EXECUTE FUNCTION start_project_yara_ruleset();
-- The projects created before the trigger above (the default project, made earlier in this file)
INSERT INTO yara_rulesets (project_id) SELECT id FROM projects ON CONFLICT (project_id) DO NOTHING;


-----------------------
-- Symbol stores (PDB symbol servers, SYMSRV layout) the decompiler service queries, one row each, lowest
-- priority first. Seeded by name from SYMBOL_STORES at decompiler service start; edited on the Settings page.
-- auth_secret is write-only for the UI (not selectable by the operator role, see Hasura metadata).
-----------------------
CREATE TABLE IF NOT EXISTS symbol_stores (
    name TEXT PRIMARY KEY CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$'),
    url TEXT NOT NULL CHECK (url ~ '^https?://[^/?#@]+(/[^?#]*)?$'),
    enabled BOOLEAN NOT NULL DEFAULT false,
    priority INTEGER NOT NULL DEFAULT 100 CHECK (priority BETWEEN 0 AND 100000),
    auth_type TEXT NOT NULL DEFAULT 'none' CHECK (auth_type IN ('none', 'basic', 'bearer')),
    auth_secret TEXT,
    -- What the UI sees of the secret: whether one is set
    has_secret BOOLEAN GENERATED ALWAYS AS (auth_secret IS NOT NULL AND auth_secret <> '') STORED,
    last_status TEXT CHECK (last_status IN ('found', 'missing', 'error', 'blocked')),
    last_error TEXT,
    last_checked_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);


-----------------------
-- FILE LINKINGS
-----------------------
CREATE TABLE IF NOT EXISTS file_linkings (
    linking_id BIGSERIAL PRIMARY KEY,
    -- Kept per project: the same source (host) in two projects has two separate sets of rows
    project_id UUID NOT NULL REFERENCES projects(id),
    -- Only known sources: unknown-origin files are never grouped as one host
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> '' AND source <> 'unknown://unknown'),
    file_path_1 TEXT NOT NULL,
    file_path_2 TEXT NOT NULL,
    link_type VARCHAR(255),  -- Optional: to specify the type of relationship
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(project_id, source, file_path_1, file_path_2)
);

-- Create indexes for efficient lookups in both directions
CREATE INDEX IF NOT EXISTS idx_file_linkings_file_1 ON file_linkings(file_path_1);
CREATE INDEX IF NOT EXISTS idx_file_linkings_file_2 ON file_linkings(file_path_2);
CREATE INDEX IF NOT EXISTS idx_file_linkings_source ON file_linkings(project_id, source);


-----------------------
-- FILE LISTINGS
-----------------------
-- File browser: parent folder of a file_listings path in the UI's form (leading slashes stripped,
-- '/'-separated, '' for the root), e.g. '/a/b/c.txt' -> 'a/b', 'c.txt' -> ''.
CREATE OR REPLACE FUNCTION file_listing_parent(file_path text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $$ SELECT regexp_replace(ltrim(file_path, '/'), '/?[^/]*$', '') $$;

CREATE TABLE IF NOT EXISTS file_listings (
    listing_id BIGSERIAL PRIMARY KEY,
    -- Kept per project: the same source (host) in two projects has two separate sets of rows
    project_id UUID NOT NULL REFERENCES projects(id),
    -- Only known sources: unknown-origin files are never grouped as one host
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> '' AND source <> 'unknown://unknown'),
    path TEXT NOT NULL,
    object_id UUID,
    status VARCHAR(50) NOT NULL CHECK (status IN ('needs_to_be_collected', 'not_exists', 'collected', 'not_wanted')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    path_lower TEXT GENERATED ALWAYS AS (LOWER(path)) STORED,
    -- The file browser's folder of the row. A plain column, not an expression index: the browser reads through row
    -- level security, and a predicate on a function that is not leakproof cannot be an index condition there.
    parent_path TEXT COLLATE "C" GENERATED ALWAYS AS (file_listing_parent(path)) STORED,
    UNIQUE(project_id, source, path_lower),
    FOREIGN KEY (object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE
);

-- Create indexes for efficient queries
CREATE INDEX IF NOT EXISTS idx_file_listings_source ON file_listings(project_id, source);
CREATE INDEX IF NOT EXISTS idx_file_listings_status ON file_listings(status);
CREATE INDEX IF NOT EXISTS idx_file_listings_object_id ON file_listings(object_id);
-- Create composite index for efficient path prefix queries
CREATE INDEX IF NOT EXISTS idx_file_listings_source_path ON file_listings(project_id, source, path);
-- Create trigram index for path pattern matching
CREATE INDEX IF NOT EXISTS idx_file_listings_path_trgm ON file_listings USING gist (path gist_trgm_ops);

-- Helper functions for file browser hierarchical navigation
CREATE OR REPLACE FUNCTION get_path_depth(file_path text)
RETURNS integer AS $$
BEGIN
    -- Count forward slashes to determine depth
    -- Root files (no slash) are depth 0, /folder/file is depth 1, etc.
    IF file_path = '' OR file_path IS NULL THEN
        RETURN 0;
    END IF;
    RETURN array_length(string_to_array(file_path, '/'), 1) - 1;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

CREATE OR REPLACE FUNCTION get_path_parent(file_path text)
RETURNS text AS $$
BEGIN
    -- Return parent path, handling edge cases
    IF file_path IS NULL OR file_path = '' OR position('/' in file_path) = 0 THEN
        RETURN '';
    END IF;
    RETURN regexp_replace(file_path, '/[^/]*$', '');
END;
$$ LANGUAGE plpgsql IMMUTABLE;

CREATE OR REPLACE FUNCTION get_path_filename(file_path text)
RETURNS text AS $$
BEGIN
    -- Extract just the filename/folder name from full path
    IF file_path IS NULL OR file_path = '' THEN
        RETURN '';
    END IF;
    RETURN regexp_replace(file_path, '^.*/', '');
END;
$$ LANGUAGE plpgsql IMMUTABLE;

CREATE OR REPLACE FUNCTION is_file_path(file_path text)
RETURNS boolean AS $$
BEGIN
    -- Simple heuristic: if path has an extension, it's likely a file
    -- This isn't perfect but works for most cases
    IF file_path IS NULL OR file_path = '' THEN
        RETURN false;
    END IF;
    -- Check if the last part after the final slash contains a dot
    RETURN get_path_filename(file_path) LIKE '%.%';
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- View for hierarchical file browser queries
-- This creates virtual folder entries for efficient navigation
CREATE OR REPLACE VIEW file_listings_hierarchy AS
WITH RECURSIVE folder_paths AS (
    -- Get all unique folder paths from file paths
    SELECT DISTINCT
        project_id,
        source,
        get_path_parent(path) as folder_path,
        get_path_depth(get_path_parent(path)) as depth
    FROM file_listings
    WHERE get_path_parent(path) != ''

    UNION

    -- Add parent folders recursively
    SELECT
        project_id,
        source,
        get_path_parent(folder_path) as folder_path,
        get_path_depth(get_path_parent(folder_path)) as depth
    FROM folder_paths
    WHERE get_path_parent(folder_path) != '' AND get_path_parent(folder_path) != folder_path
)
SELECT
    project_id,
    source,
    folder_path as path,
    'folder' as item_type,
    null::uuid as object_id,
    'folder' as status,
    depth,
    get_path_parent(folder_path) as parent_path,
    get_path_filename(folder_path) as name
FROM folder_paths
WHERE folder_path != ''

UNION ALL

SELECT
    project_id,
    source,
    path,
    'file' as item_type,
    object_id,
    status,
    get_path_depth(path) as depth,
    get_path_parent(path) as parent_path,
    get_path_filename(path) as name
FROM file_listings;


-----------------------
-- CREATE UPDATE FIELD TRIGGER
-----------------------

-- Updates the "updated_at" value for tables we update
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    IF row(NEW.*) IS DISTINCT FROM row(OLD.*) THEN
        NEW.updated_at = CURRENT_TIMESTAMP;
    END IF;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Create triggers for each table
CREATE OR REPLACE TRIGGER update_files_updated_at
    BEFORE UPDATE ON files
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_files_enriched_updated_at
    BEFORE UPDATE ON files_enriched
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

-- updated_at says when the rule was edited: not when file enrichment records whether it compiles
CREATE OR REPLACE TRIGGER update_yara_rules_updated_at
    BEFORE UPDATE ON yara_rules
    FOR EACH ROW
    WHEN ((OLD.name, OLD.content, OLD.source, OLD.enabled)
          IS DISTINCT FROM (NEW.name, NEW.content, NEW.source, NEW.enabled))
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_agent_definitions_updated_at
    BEFORE UPDATE ON agent_definitions
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

-- agent_definitions.file_trigger_since: now when a `file` trigger is added, its filters change (the trigger's JSON
-- differs) or the agent is enabled again; NULL without one; otherwise kept. Whatever a write puts there is replaced,
-- so the dispatcher's "no backlog" rule can't be moved back by an edit
CREATE OR REPLACE FUNCTION agent_definitions_file_trigger_since() RETURNS TRIGGER AS $$
DECLARE
    new_trigger jsonb := jsonb_path_query_first(NEW.triggers, '$[*] ? (@.type == "file")');
    old_trigger jsonb;
BEGIN
    IF new_trigger IS NULL THEN
        NEW.file_trigger_since := NULL;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        old_trigger := jsonb_path_query_first(OLD.triggers, '$[*] ? (@.type == "file")');
        IF old_trigger IS NOT DISTINCT FROM new_trigger AND OLD.file_trigger_since IS NOT NULL
           AND (OLD.enabled OR NOT NEW.enabled) THEN
            NEW.file_trigger_since := OLD.file_trigger_since;
            RETURN NEW;
        END IF;
    END IF;
    NEW.file_trigger_since := CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER agent_definitions_file_trigger_since
    BEFORE INSERT OR UPDATE ON agent_definitions
    FOR EACH ROW
    EXECUTE FUNCTION agent_definitions_file_trigger_since();

CREATE OR REPLACE TRIGGER update_symbol_stores_updated_at
    BEFORE UPDATE ON symbol_stores
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_enrichments_updated_at
    BEFORE UPDATE ON enrichments
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_enrichments_updated_at
    BEFORE UPDATE ON transforms
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_findings_updated_at
    BEFORE UPDATE ON findings
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_file_linkings_updated_at
    BEFORE UPDATE ON file_linkings
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_file_listings_updated_at
    BEFORE UPDATE ON file_listings
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();


-----------------------
-- Workflow tracking
-----------------------
CREATE TABLE IF NOT EXISTS workflows (
    wf_id VARCHAR(255) NOT NULL PRIMARY KEY,
    object_id UUID,
    -- Given by the service that starts the workflow (its file may have no row yet)
    project_id UUID NOT NULL REFERENCES projects(id),
    enrichments_success TEXT[] DEFAULT '{}',
    enrichments_failure TEXT[] DEFAULT '{}',
    status TEXT NOT NULL CHECK (status IN ('SCHEDULED', 'RUNNING', 'COMPLETED', 'FAILED', 'TIMEOUT')),
    runtime_seconds REAL,
    start_time TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Used by subscription handlers (noseyparker, dotnet) for workflow updates by object_id
-- Partial index: only indexes active workflows to reduce size and write overhead
CREATE INDEX IF NOT EXISTS idx_workflows_object_id_active ON workflows(object_id) WHERE status IN ('SCHEDULED', 'RUNNING');

-- The workflow timeout sweep (common/workflows/timeouts.py) reads the running workflows oldest first
-- Partial index: only running workflows, so it stays small
CREATE INDEX IF NOT EXISTS idx_workflows_running_start ON workflows(start_time, wf_id) WHERE status = 'RUNNING';


-----------------------
-- DAPR State Store
-----------------------
-- The tables of Dapr's PostgreSQL state store (v2, tablePrefix dapr.dapr_, metadataTableName dapr.dapr_metadata):
-- workflow state. Every sidecar logs in as nemesis_dapr, which owns the schema dapr and the tables and nothing else.
-- They are made here to get the autovacuum settings below; Dapr's own migrations then add their index and row_id
-- column. housekeeping reads and deletes the rows of an expunged project's workflows (WHO MAY DO WHAT, at the end of
-- this file). nemesis is a member of nemesis_dapr only to make them (on RDS common.db_bootstrap grants it).
CREATE SCHEMA IF NOT EXISTS dapr AUTHORIZATION nemesis_dapr;
-- This table experiences high churn with frequent inserts and deletes
CREATE TABLE IF NOT EXISTS dapr.dapr_state (
    key TEXT PRIMARY KEY,
    value BYTEA NOT NULL,
    etag UUID NOT NULL DEFAULT gen_random_uuid(),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    updated_at TIMESTAMP WITH TIME ZONE,
    expires_at TIMESTAMP WITH TIME ZONE
);

-- Dapr metadata table
CREATE TABLE IF NOT EXISTS dapr.dapr_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Configure aggressive autovacuum for dapr_state due to high insert/delete churn
-- This prevents table bloat during bursty workloads
ALTER TABLE dapr.dapr_state SET (
    autovacuum_vacuum_scale_factor = 0.02,      -- Vacuum when 2% of rows change (default: 20%)
    autovacuum_vacuum_cost_delay = 2,            -- Aggressive vacuuming with minimal delay
    autovacuum_vacuum_cost_limit = 2000,         -- Allow more vacuum work per round (default: 200)
    autovacuum_analyze_scale_factor = 0.05       -- Update statistics when 5% of rows change
);
ALTER TABLE dapr.dapr_state OWNER TO nemesis_dapr;
ALTER TABLE dapr.dapr_metadata OWNER TO nemesis_dapr;


-----------------------
-- Container Processing Tracking
-----------------------
-- One archive import (the Containers page): an upload to POST /containers, a file of the mounted folder, or a stored
-- file extracted from the File Viewer. file-enrichment creates the row when it accepts the import, and alone writes
-- it: its import workflow (archive_import.py) records the extraction batch by batch, its workflow completion counts
-- the children's enrichments. container_id is the import ID.
-- status: submitted (accepted) -> processing (the workflow started; waiting for the archive worker) -> extracting
-- (batches are being committed) -> extracted (extraction ended, children are enriched) -> workflows_complete; or
-- failed. outcome says how the extraction ended (NULL until it has).
CREATE TABLE IF NOT EXISTS container_processing (
    container_id UUID NOT NULL PRIMARY KEY DEFAULT gen_random_uuid(),
    container_type VARCHAR(50) NOT NULL CHECK (container_type IN ('zip', '7z', 'tar', 'dd_image', 'unknown')),
    import_kind VARCHAR(20) NOT NULL DEFAULT 'upload' CHECK (import_kind IN ('upload', 'mounted', 'stored_object')),
    -- The archive: a stored object of the project (upload, stored_object), or a claimed file of the mounted folder
    -- (its path under the claims folder)
    source_object_id UUID,
    claim_path TEXT,
    original_filename VARCHAR(255),
    original_size BIGINT,
    -- The container's path on its original system: its extracted files' paths are this, '!/', then their path
    -- inside it (common/container_paths.py). The file browser shows a folder '<this>!' as its contents
    container_path TEXT,
    agent_id VARCHAR(255) NOT NULL,
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project_id UUID NOT NULL REFERENCES projects(id),
    status VARCHAR(50) NOT NULL DEFAULT 'submitted' CHECK (status IN (
        'submitted', 'processing', 'extracting', 'extracted', 'workflows_complete', 'failed'
    )),
    outcome VARCHAR(20) CHECK (outcome IN (
        'succeeded', 'partial', 'empty', 'unreadable', 'not_archive', 'timed_out', 'failed', 'refused'
    )),
    -- The import workflow's instance, and when the import must have ended (the timeout sweep fails it after)
    workflow_id VARCHAR(255),
    deadline TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP + interval '1 day',
    -- Extraction batches committed: the next batch's number, and what makes committing a batch safe to repeat
    batches_committed INTEGER NOT NULL DEFAULT 0,
    members_failed INTEGER NOT NULL DEFAULT 0,
    members_skipped INTEGER NOT NULL DEFAULT 0,
    total_files_extracted INTEGER NOT NULL DEFAULT 0,
    total_bytes_extracted BIGINT NOT NULL DEFAULT 0,
    submitted_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    processing_started_at TIMESTAMP WITH TIME ZONE,
    processing_completed_at TIMESTAMP WITH TIME ZONE,
    error_message TEXT,
    workflows_completed INTEGER NOT NULL DEFAULT 0,
    workflows_failed INTEGER NOT NULL DEFAULT 0,
    workflows_total INTEGER NOT NULL DEFAULT 0,
    total_bytes_processed BIGINT NOT NULL DEFAULT 0
);

-- Work the archive worker has to do now besides imports: an interactive ZIP read web-api is waiting for, or a
-- listing an enrichment workflow is waiting for. The row is removed when the call ends, and counts only until
-- expires_at, so one whose caller died stops counting on its own.
CREATE TABLE IF NOT EXISTS archive_worker_requests (
    request_id UUID NOT NULL PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id),
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);


-----------------------
-- Chromium schema/tables
-----------------------

CREATE SCHEMA chromium;

-- "urls" table in "History" file
CREATE TABLE IF NOT EXISTS chromium.history (
    id SERIAL PRIMARY KEY,
    originating_object_id UUID,
    agent_id VARCHAR(255),
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project_id UUID NOT NULL REFERENCES projects(id),
    username TEXT,                              -- username extracted from user data directory, if applicable
    browser TEXT,                               -- browser name extracted from user data directory, if applicable

    url TEXT,                                   -- extracted from the Chromium DB
    title TEXT,                                 -- extracted from the Chromium DB
    visit_count BIGINT,                         -- extracted from the Chromium DB
    last_visit_time TIMESTAMP WITH TIME ZONE,   -- extracted from the Chromium DB

    FOREIGN KEY (originating_object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE
);
-- Rows from an unknown source never merge: they may come from different machines.
-- NULLS NOT DISTINCT: rows with no username (unrecognised path) or NULL values still hit the conflict on re-ingest.
CREATE UNIQUE INDEX IF NOT EXISTS chromium_history_source_key ON chromium.history (project_id, source, username, browser, url, title, last_visit_time)
    NULLS NOT DISTINCT WHERE source <> 'unknown://unknown';

-- "downloads" table in "History" file
CREATE TABLE IF NOT EXISTS chromium.downloads (
    id SERIAL PRIMARY KEY,
    originating_object_id UUID,
    agent_id VARCHAR(255),
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project_id UUID NOT NULL REFERENCES projects(id),
    username TEXT,                              -- username extracted from user data directory, if applicable
    browser TEXT,                               -- browser name extracted from user data directory, if applicable

    url TEXT,                                   -- extracted from the Chromium DB
    download_path TEXT,                         -- extracted from the Chromium DB `target_path` field
    start_time TIMESTAMP WITH TIME ZONE,        -- extracted from the Chromium DB
    end_time TIMESTAMP WITH TIME ZONE,          -- extracted from the Chromium DB
    total_bytes BIGINT,                         -- extracted from the Chromium DB

    FOREIGN KEY (originating_object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE
);
-- Rows from an unknown source never merge: they may come from different machines.
-- NULLS NOT DISTINCT: rows with no username (unrecognised path) or NULL values still hit the conflict on re-ingest.
CREATE UNIQUE INDEX IF NOT EXISTS chromium_downloads_source_key ON chromium.downloads (project_id, source, username, browser, url, download_path, start_time)
    NULLS NOT DISTINCT WHERE source <> 'unknown://unknown';

-- extracted from a Chromium "Local State" file
CREATE TABLE chromium.state_keys (
    id SERIAL PRIMARY KEY,
    originating_object_id UUID,
    agent_id VARCHAR(255),
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project_id UUID NOT NULL REFERENCES projects(id),
    username TEXT,                                      -- username extracted from user data directory, if applicable
    browser TEXT,                                       -- browser name extracted from user data directory, if applicable
    local_state_path TEXT,                              -- the Local State file's path (tells apart rows with no username)

    key_masterkey_guid UUID,                            -- associated masterkey GUID for key_bytes_enc
    key_bytes_enc BYTEA,                                -- os_crypt.encrypted_key in Chromium `Local State` file (pre v127)
    key_bytes_dec BYTEA,
    key_is_decrypted BOOLEAN,

    app_bound_key_enc BYTEA,                            -- os_crypt.app_bound_encrypted_key in Chromium `Local State` file (post v127)
    app_bound_key_system_masterkey_guid UUID,           -- associated _system_ masterkey GUID for key_bytes_enc
    app_bound_key_system_dec BYTEA,                     -- intermediate dec value after the SYSTEM key has been used
    app_bound_key_user_masterkey_guid UUID,             -- associated _user_ masterkey GUID for app_bound_key_system_dec
    app_bound_key_user_dec BYTEA,                       -- intermediate dec value after the USER key has been used (before chromekey for v3)
    app_bound_key_dec BYTEA,                            -- completely dec value
    app_bound_key_is_decrypted BOOLEAN,

    FOREIGN KEY (originating_object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE
);
-- Rows from an unknown source never merge: they may come from different machines.
-- A Local State whose path names no user (an unrecognised path, or one inside a container) is keyed by its path instead:
-- the same file ingested again hits the conflict, and two profiles of unknown users are never merged.
CREATE UNIQUE INDEX IF NOT EXISTS chromium_state_keys_source_key ON chromium.state_keys (project_id, source, username, browser, (CASE WHEN username IS NULL THEN local_state_path END))
    NULLS NOT DISTINCT WHERE source <> 'unknown://unknown';

-- AES keys extracted from a CNG "Google Chromekey1" CNG file from C:\ProgramData\Microsoft\Crypto\SystemKeys\
--      Used in v3 of the Chromium ABE decryption
CREATE TABLE chromium.chrome_keys (
    id SERIAL PRIMARY KEY,
    originating_object_id UUID,
    agent_id VARCHAR(255),
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),                               -- should only be one key per host/source
    project_id UUID NOT NULL REFERENCES projects(id),

    key_masterkey_guid UUID,                            -- associated _system_ masterkey GUID for key_bytes_enc
    key_bytes_enc BYTEA,                                -- the raw DPAPI blob bytes from the CNG file
    key_bytes_dec BYTEA,                                -- completely dec AES key value
    key_is_decrypted BOOLEAN,

    FOREIGN KEY (originating_object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE,
    -- Keyed by host too: the same SYSTEM masterkey GUID from another source must not replace this host's key
    UNIQUE (project_id, source, key_masterkey_guid)
);

-- Create indexes for masterkey GUID lookups on state_keys
CREATE INDEX IF NOT EXISTS idx_state_keys_key_masterkey_guid ON chromium.state_keys(key_masterkey_guid) WHERE key_is_decrypted = FALSE;
CREATE INDEX IF NOT EXISTS idx_state_keys_app_bound_system_mk_guid ON chromium.state_keys(app_bound_key_system_masterkey_guid) WHERE length(app_bound_key_system_dec) = 0;
CREATE INDEX IF NOT EXISTS idx_state_keys_app_bound_user_mk_guid ON chromium.state_keys(app_bound_key_user_masterkey_guid) WHERE length(app_bound_key_user_dec) = 0;

-- "logins" table in "Login Data" file
CREATE TABLE IF NOT EXISTS chromium.logins (
    id SERIAL PRIMARY KEY,
    originating_object_id UUID,
    agent_id VARCHAR(255),
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project_id UUID NOT NULL REFERENCES projects(id),
    username TEXT,                                      -- username extracted from user data directory, if applicable
    browser TEXT,                                       -- browser name extracted from user data directory, if applicable

    origin_url TEXT,                                    -- extracted from the Chromium DB
    username_value TEXT,                                -- extracted from the Chromium DB
    signon_realm TEXT,                                  -- extracted from the Chromium DB
    date_created TIMESTAMP WITH TIME ZONE,              -- extracted from the Chromium DB
    date_last_used TIMESTAMP WITH TIME ZONE,            -- extracted from the Chromium DB
    date_password_modified TIMESTAMP WITH TIME ZONE,    -- extracted from the Chromium DB
    times_used BIGINT,                                  -- extracted from the Chromium DB

    encryption_type TEXT,                               -- carved from the `password_value_enc` bytes - dpapi, key, or abe (app-bound-encryption)
    masterkey_guid UUID,                                -- if encryption_type == dpapi, associated masterkey GUID
    state_key_id INTEGER,                               -- if encryption_type != dpapi, linked to "id" in `chromium.state_keys`
    is_decrypted BOOLEAN,
    password_value_enc BYTEA,                           -- extracted from the Chromium DB `password_value` field
    password_value_dec TEXT,

    FOREIGN KEY (originating_object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE,
    FOREIGN KEY (state_key_id) REFERENCES chromium.state_keys(id) ON DELETE SET NULL
);
-- Rows from an unknown source never merge: they may come from different machines.
-- NULLS NOT DISTINCT: rows with no username (unrecognised path) or NULL values still hit the conflict on re-ingest.
CREATE UNIQUE INDEX IF NOT EXISTS chromium_logins_source_key ON chromium.logins (project_id, source, username, browser, origin_url, username_value)
    NULLS NOT DISTINCT WHERE source <> 'unknown://unknown';

-- "cookies" table in "Cookies" file
CREATE TABLE IF NOT EXISTS chromium.cookies (
    id SERIAL PRIMARY KEY,
    originating_object_id UUID,
    agent_id VARCHAR(255),
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project_id UUID NOT NULL REFERENCES projects(id),
    username TEXT,                                      -- username extracted from user data directory, if applicable
    browser TEXT,                                       -- browser name extracted from user data directory, if applicable

    host_key TEXT,                                      -- extracted from the Chromium DB
    name TEXT,                                          -- extracted from the Chromium DB
    path TEXT,                                          -- extracted from the Chromium DB
    creation_utc TIMESTAMP WITH TIME ZONE,              -- extracted from the Chromium DB
    expires_utc TIMESTAMP WITH TIME ZONE,               -- extracted from the Chromium DB
    last_access_utc TIMESTAMP WITH TIME ZONE,           -- extracted from the Chromium DB
    last_update_utc TIMESTAMP WITH TIME ZONE,           -- extracted from the Chromium DB
    is_secure BOOLEAN,                                  -- extracted from the Chromium DB
    is_httponly BOOLEAN,                                -- extracted from the Chromium DB
    is_persistent BOOLEAN,                              -- extracted from the Chromium DB
    samesite TEXT,                                      -- extracted from the Chromium DB, translated from int
    source_port BIGINT,                                 -- extracted from the Chromium DB

    encryption_type TEXT,                               -- carved from the `encrypted_value` field - dpapi, key, or abe (app-bound-encryption)
    masterkey_guid UUID,                                -- if encryption_type == dpapi, associated masterkey GUID
    state_key_id INTEGER,                               -- if encryption_type != dpapi, linked to "id" in `chromium.state_keys`
    is_decrypted BOOLEAN,
    value_enc BYTEA,                                    -- extracted from the Chromium DB `encrypted_value` field
    value_dec TEXT,
    db_meta_version INTEGER,                            -- Cookies DB `meta` version; >= 24 means decrypted values start with SHA-256(host_key)

    FOREIGN KEY (originating_object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE,
    FOREIGN KEY (state_key_id) REFERENCES chromium.state_keys(id) ON DELETE SET NULL
);
-- Rows from an unknown source never merge: they may come from different machines.
-- NULLS NOT DISTINCT: rows with no username (unrecognised path) or NULL values still hit the conflict on re-ingest.
CREATE UNIQUE INDEX IF NOT EXISTS chromium_cookies_source_key ON chromium.cookies (project_id, source, username, browser, host_key, name, path)
    NULLS NOT DISTINCT WHERE source <> 'unknown://unknown';

-- DPAPI tables
CREATE SCHEMA dpapi;

-- Every DPAPI table is scoped to a project: key material from one engagement never decrypts data in another.
CREATE TABLE IF NOT EXISTS dpapi.masterkeys (
    id SERIAL PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id),
    guid TEXT NOT NULL,
    encrypted_key_usercred BYTEA,
    encrypted_key_backup BYTEA,
    plaintext_key BYTEA,
    plaintext_key_sha1 BYTEA,
    backup_key_guid TEXT,
    masterkey_type TEXT NOT NULL DEFAULT 'unknown' CHECK (masterkey_type IN ('unknown', 'user', 'system', 'system_user')),
    -- TRUE only when the plaintext came out of the MASTERKEY structure with its HMAC checked under a credential key
    -- (user credential or DPAPI_SYSTEM). Domain backup (BBK), LSASS and submitted plaintexts cannot be authenticated.
    plaintext_verified BOOLEAN NOT NULL DEFAULT FALSE,
    plaintext_source TEXT CHECK (plaintext_source IN ('credential', 'dpapi_system', 'domain_backup_key', 'lsass', 'submitted')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project_id, guid),
    CHECK (NOT plaintext_verified OR (plaintext_key IS NOT NULL AND plaintext_source IN ('credential', 'dpapi_system')))
);

CREATE TABLE IF NOT EXISTS dpapi.domain_backup_keys (
    id SERIAL PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id),
    guid TEXT NOT NULL,
    key_data BYTEA NOT NULL,
    domain_controller TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project_id, guid)
);

CREATE TABLE IF NOT EXISTS dpapi.system_credentials (
    id SERIAL PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id),
    user_key BYTEA NOT NULL,
    machine_key BYTEA NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project_id, user_key, machine_key)
);

-- The (project_id, ...) unique constraints index project-first lookups; these cover the remaining filters.
CREATE INDEX IF NOT EXISTS idx_dpapi_masterkeys_project_backup_key ON dpapi.masterkeys(project_id, backup_key_guid);
CREATE INDEX IF NOT EXISTS idx_dpapi_masterkeys_project_type ON dpapi.masterkeys(project_id, masterkey_type);

-- Create triggers for DPAPI tables
CREATE OR REPLACE TRIGGER update_dpapi_masterkeys_updated_at
    BEFORE UPDATE ON dpapi.masterkeys
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_dpapi_domain_backup_keys_updated_at
    BEFORE UPDATE ON dpapi.domain_backup_keys
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_dpapi_system_credentials_updated_at
    BEFORE UPDATE ON dpapi.system_credentials
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();


-----------------------
-- UI SCALE: dashboard, reporting, file browser, containers
-----------------------
-- Dashboard "files over time" chart: per-interval counts of submitted files (index-only range counts
-- instead of one full files_enriched scan per interval).
CREATE INDEX IF NOT EXISTS idx_files_enriched_created_at_submitted
    ON files_enriched (created_at) WHERE originating_object_id IS NULL;

-- Source reports (web_api reporting_routes) filter files with UPPER(source) = <source>.
CREATE INDEX IF NOT EXISTS idx_files_enriched_upper_source ON files_enriched (UPPER(source));

-- One folder level of a project's source at a time (web_api file_browser_routes): files of a folder are an index range
-- (keyset-paged by path) and sub-folders are found with a loose index scan over the parent column,
-- which needs byte ("C") ordering.
CREATE INDEX IF NOT EXISTS idx_file_listings_browse ON file_listings (project_id, source, parent_path, path);

-- Containers page: newest first.
CREATE INDEX IF NOT EXISTS idx_container_processing_submitted_at ON container_processing (submitted_at DESC);
-- File browser: which '<path>!' folders of a source are a container's contents (web_api file_browser_routes).
-- On the column itself, not ltrim() of it: the browser reads through row level security, where only leakproof
-- comparisons become index conditions.
CREATE INDEX IF NOT EXISTS idx_container_processing_browse ON container_processing (project_id, source, container_path);

-- Imports the archive worker still has work for, by project: archive_worker_demand() counts them, web-api's object key
-- route looks a project up in them, the timeout sweep reads their deadlines
CREATE INDEX IF NOT EXISTS idx_container_processing_worker_active ON container_processing (project_id, deadline)
    WHERE status IN ('submitted', 'processing', 'extracting');
-- One extraction of a stored file at a time: a second request while one runs gets the running one
CREATE UNIQUE INDEX IF NOT EXISTS idx_container_processing_stored_active ON container_processing (source_object_id)
    WHERE import_kind = 'stored_object' AND status IN ('submitted', 'processing', 'extracting');
CREATE INDEX IF NOT EXISTS idx_archive_worker_requests_project ON archive_worker_requests (project_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_archive_worker_requests_expires ON archive_worker_requests (expires_at);

-- How much work the archive worker has: imports of active projects that are not past extracting, plus the requests
-- waiting for it. An autoscaler polls it (0: the worker may scale to zero). SECURITY DEFINER, so a login granted only
-- EXECUTE on it can call it and reads nothing else.
CREATE OR REPLACE FUNCTION public.archive_worker_demand() RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT (
        (SELECT count(*) FROM public.container_processing cp
         WHERE cp.status IN ('submitted', 'processing', 'extracting')
           AND EXISTS (SELECT 1 FROM public.projects p WHERE p.id = cp.project_id AND p.state = 'active'))
        + (SELECT count(*) FROM public.archive_worker_requests r WHERE r.expires_at > now())
    )::integer
$$;
REVOKE ALL ON FUNCTION public.archive_worker_demand() FROM PUBLIC;

-----------------------
-- SCALE INDEXES: FILE VIEWER / CHROMIUM / DPAPI
-----------------------
-- File viewer lookups by object_id (enrichment tabs, transforms, workflow status) and
-- derived/child files by originating_object_id (containers can have 100k+ children)
CREATE INDEX IF NOT EXISTS idx_files_enriched_originating_object_id ON files_enriched(originating_object_id);
-- One result per module and file: a replayed activity or a re-run replaces it instead of adding a duplicate (audit #84)
CREATE UNIQUE INDEX IF NOT EXISTS idx_enrichments_object_id_module ON enrichments(object_id, module_name);
CREATE INDEX IF NOT EXISTS idx_transforms_object_id ON transforms(object_id);
-- A transform is stored once: a replayed store activity doesn't add a second row for the same output
CREATE UNIQUE INDEX IF NOT EXISTS idx_transforms_object_transform ON transforms(object_id, transform_object_id);
CREATE INDEX IF NOT EXISTS idx_transforms_object_module ON transforms(object_id, module_name);
CREATE INDEX IF NOT EXISTS idx_workflows_object_id ON workflows(object_id);

-- Chromium tables: originating_object_id serves per-file lookups and the ON DELETE CASCADE
-- from files_enriched; (sort column, id) serves the UI's default sort + stable paging
CREATE INDEX IF NOT EXISTS idx_chromium_history_originating_object_id ON chromium.history(originating_object_id);
CREATE INDEX IF NOT EXISTS idx_chromium_history_last_visit_time ON chromium.history(last_visit_time, id);
CREATE INDEX IF NOT EXISTS idx_chromium_downloads_originating_object_id ON chromium.downloads(originating_object_id);
CREATE INDEX IF NOT EXISTS idx_chromium_downloads_end_time ON chromium.downloads(end_time, id);
CREATE INDEX IF NOT EXISTS idx_chromium_logins_originating_object_id ON chromium.logins(originating_object_id);
CREATE INDEX IF NOT EXISTS idx_chromium_logins_times_used ON chromium.logins(times_used, id);
CREATE INDEX IF NOT EXISTS idx_chromium_cookies_originating_object_id ON chromium.cookies(originating_object_id);
CREATE INDEX IF NOT EXISTS idx_chromium_cookies_last_access_utc ON chromium.cookies(last_access_utc, id);
CREATE INDEX IF NOT EXISTS idx_chromium_state_keys_originating_object_id ON chromium.state_keys(originating_object_id, id);
-- FK lookups for ON DELETE SET NULL from chromium.state_keys (without these, deleting a state
-- key, e.g. via a files_enriched cascade, seq-scans all cookies/logins per row)
CREATE INDEX IF NOT EXISTS idx_chromium_cookies_state_key_id ON chromium.cookies(state_key_id);
CREATE INDEX IF NOT EXISTS idx_chromium_logins_state_key_id ON chromium.logins(state_key_id);


-----------------------
-- AUTHENTICATION AND AUTHORIZATION
-----------------------
-- Users, roles, groups, grants and the tokens that authenticate requests. web-api owns these tables; the permission
-- catalogue is libs/common/common/auth/permissions.py (with the tools in libs/common/common/workspaces.py), and the
-- roles a deployment starts with (libs/common/common/auth/roles.py) are written at startup.
CREATE SCHEMA IF NOT EXISTS auth;

-- A role is a named set of permissions, of one of two kinds, both held through grants (auth.grants):
--   system   Nemesis-wide permissions, held by an account directly or through its groups; several add up
--   project  project and tool permissions, in one project or in all of them
-- builtin: written by web-api at startup when missing (the seeded roles); only the system role Admin is rewritten.
CREATE TABLE IF NOT EXISTS auth.roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(64) NOT NULL CHECK (btrim(name) <> ''),
    kind VARCHAR(16) NOT NULL CHECK (kind IN ('system', 'project')),
    description TEXT NOT NULL DEFAULT '',
    builtin BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    -- One name per kind: a system role and a project role may share one (Operator, Pm, ...), as a person's system
    -- role and the project role they are usually granted do
    UNIQUE (name, kind),
    -- What grants refer to: a role of the kind they need
    UNIQUE (id, kind)
);

CREATE TABLE IF NOT EXISTS auth.role_permissions (
    role_id UUID NOT NULL REFERENCES auth.roles(id) ON DELETE CASCADE,
    permission VARCHAR(64) NOT NULL,
    PRIMARY KEY (role_id, permission)
);

-- A person (kind 'user') or a non-human account that only uses API tokens (kind 'service').
-- A user signs in with a password (password_hash), through the identity provider (oidc_issuer + oidc_subject), or
-- both. What a user may do, in Nemesis and in each project, comes from their grants: an account without a system-role
-- grant in force has no system permissions.
CREATE TABLE IF NOT EXISTS auth.users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(255) NOT NULL CHECK (btrim(username) <> ''),
    kind VARCHAR(16) NOT NULL DEFAULT 'user' CHECK (kind IN ('user', 'service')),
    display_name VARCHAR(255) NOT NULL DEFAULT '',
    email VARCHAR(320),
    password_hash TEXT,
    -- The password was generated by an administrator (a new account, a reset): the user chooses their own before
    -- they can do anything else (web-api refuses every other request until then)
    password_must_change BOOLEAN NOT NULL DEFAULT FALSE,
    oidc_issuer TEXT,
    oidc_subject TEXT,
    -- Made by an administrator for someone who will use single sign-on: their first sign-in with this email
    -- address, verified by the provider, takes the account (web_api.auth.sso). It has no other way in.
    sso_pending BOOLEAN NOT NULL DEFAULT FALSE,
    -- The provider it waits for (its issuer): a sign-in through another one, configured later, can't take it
    sso_pending_issuer TEXT,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMP WITH TIME ZONE,
    last_login_at TIMESTAMP WITH TIME ZONE,
    -- The project the web interface last worked in, so every browser and sign-in starts there (deleting the
    -- project clears it; web-api ignores it once the user can no longer reach the project)
    active_project_id UUID REFERENCES projects(id) ON DELETE SET NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL)),
    -- A service account is nobody's identity: no password, no provider, no address
    CHECK (kind = 'user' OR (password_hash IS NULL AND oidc_issuer IS NULL AND email IS NULL)),
    -- Its address is plain ASCII (as many bytes as characters): no letter of another script folds onto it
    CHECK (NOT sso_pending OR (kind = 'user' AND password_hash IS NULL AND oidc_subject IS NULL
                               AND email IS NOT NULL AND btrim(email) <> ''
                               AND octet_length(email) = char_length(email))),
    CHECK (sso_pending = (sso_pending_issuer IS NOT NULL)),
    UNIQUE (oidc_issuer, oidc_subject)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_users_username ON auth.users (lower(username));
-- One waiting account per address: a sign-in never has to choose between two
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_users_sso_pending_email ON auth.users (lower(btrim(email))) WHERE sso_pending;

-- Wrong passwords per account and client address. Repeated failures lock out that address for that account only, so
-- nobody can keep someone else from signing in by guessing their name; failed_logins and locked_until on auth.users
-- are a much higher ceiling over all addresses, against guessing from many.
CREATE TABLE IF NOT EXISTS auth.login_failures (
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    source VARCHAR(64) NOT NULL,
    failures INTEGER NOT NULL,
    locked_until TIMESTAMP WITH TIME ZONE,
    last_failure_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, source)
);

-- The account that automated finding triage is recorded under (findings_triage_history.username; the agents
-- hooks, common.auth.agent_accounts.BUILTIN_AGENT_ACCOUNT), and that the built-in agents' triggered runs act as. It
-- has no password and no tokens, so nothing can sign in as it, and it exists so that no person can be given its name.
-- web-api gives it the seeded project role Agent in every project (a global access grant) once, in the start that
-- creates that role (auth/service.py); after that its grants are an administrator's to change.
INSERT INTO auth.users (username, kind, display_name)
VALUES ('triage-agent', 'service', 'Automated finding triage')
ON CONFLICT DO NOTHING;

-- Tokens are stored as SHA-256 hashes (see libs/common/common/auth/tokens.py); the token itself is shown once.
CREATE TABLE IF NOT EXISTS auth.sessions (
    token_sha256 CHAR(64) PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth.sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth.sessions (expires_at);

-- The cookie a browser session gets to open the operations tools (web_api/auth/operations.py). It ends with its
-- session: signing out, a password change or a removed account delete the session and, with it, this row.
CREATE TABLE IF NOT EXISTS auth.operations_passes (
    token_sha256 CHAR(64) PRIMARY KEY,
    session_sha256 CHAR(64) NOT NULL REFERENCES auth.sessions(token_sha256) ON DELETE CASCADE,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_operations_passes_session ON auth.operations_passes (session_sha256);

-- Single sign-on in progress. A row lives for minutes and is used once.
--   oidc_logins: a browser was sent to the identity provider; the callback needs the PKCE verifier and the nonce.
--   sso_codes:   the callback succeeded; the page exchanges this code (it travels in a URL) for a session token.
CREATE TABLE IF NOT EXISTS auth.oidc_logins (
    state_sha256 CHAR(64) PRIMARY KEY,
    code_verifier TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE TABLE IF NOT EXISTS auth.sso_codes (
    code_sha256 CHAR(64) PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);

-- project_ids: NULL means every project its owner can access; otherwise only the ones listed (and only while the
-- owner can access them).
CREATE TABLE IF NOT EXISTS auth.api_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_sha256 CHAR(64) NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL CHECK (btrim(name) <> ''),
    project_ids UUID[],
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE,
    revoked_at TIMESTAMP WITH TIME ZONE,
    last_used_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_auth_api_tokens_user ON auth.api_tokens (user_id);

-- A token one service mints to act for a user at another (web-api, for a user's request that the agents service
-- carries out). Lives for a minute or two, and only the service named in `audience` accepts it. `project_ids` carries
-- over the limit of the credential the user presented.
-- The agents service mints one per agent run attempt for web-api's MCP server (audience 'web-api'), naming the run in
-- `agent_run_id`: web-api accepts it only while that run is running, and deleting the run deletes its tokens.
CREATE TABLE IF NOT EXISTS auth.delegated_tokens (
    token_sha256 CHAR(64) PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    audience VARCHAR(64) NOT NULL CHECK (btrim(audience) <> ''),
    project_ids UUID[],
    agent_run_id UUID REFERENCES agent_runs(id) ON DELETE CASCADE,  -- agent_runs is defined above (AGENTS)
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_delegated_tokens_expires ON auth.delegated_tokens (expires_at);
-- The cascade from a deleted run (housekeeping deletes runs in bulk) finds its tokens by this
CREATE INDEX IF NOT EXISTS idx_auth_delegated_tokens_agent_run ON auth.delegated_tokens (agent_run_id)
    WHERE agent_run_id IS NOT NULL;

-- The command-line tool's sign-ins (`nemesis login`, docs/authentication.md "The command-line tool"), OAuth's
-- authorization code flow with PKCE:
--   cli_codes:         a signed-in user allowed a CLI in the web interface; the CLI exchanges the code, with the
--                      verifier of `code_challenge`, once and within minutes. Kept, used or not, for 30 days
--                      after it runs out, so that a challenge is allowed once (a reloaded /cli-login page)
--   cli_logins:        one CLI's sign-in, until revoked or unused for a while. Holds the current refresh token; the
--                      one it replaced is kept to recognise a stolen copy being used (the sign-in is then revoked)
--   cli_access_tokens: the short-lived bearer tokens a sign-in hands out; valid only while their sign-in is
CREATE TABLE IF NOT EXISTS auth.cli_codes (
    code_sha256 CHAR(64) PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    code_challenge VARCHAR(128) NOT NULL UNIQUE,
    redirect_uri TEXT,  -- NULL: the code was shown to be pasted into the terminal
    name VARCHAR(255) NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    used_at TIMESTAMP WITH TIME ZONE  -- when the CLI exchanged it
);
CREATE TABLE IF NOT EXISTS auth.cli_logins (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL CHECK (btrim(name) <> ''),
    refresh_sha256 CHAR(64) NOT NULL UNIQUE,
    previous_refresh_sha256 CHAR(64),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    refreshed_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP WITH TIME ZONE,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,  -- the refresh token's end: moves on with each refresh
    revoked_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_auth_cli_logins_user ON auth.cli_logins (user_id);
CREATE INDEX IF NOT EXISTS idx_auth_cli_logins_previous ON auth.cli_logins (previous_refresh_sha256);
CREATE TABLE IF NOT EXISTS auth.cli_access_tokens (
    token_sha256 CHAR(64) PRIMARY KEY,
    login_id UUID NOT NULL REFERENCES auth.cli_logins(id) ON DELETE CASCADE,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_cli_access_tokens_login ON auth.cli_access_tokens (login_id);
CREATE INDEX IF NOT EXISTS idx_auth_cli_access_tokens_expires ON auth.cli_access_tokens (expires_at);

-- Other systems the agents can use as the user who asked (docs/authentication.md, "Connectors").
--   connectors:       what an administrator set up. kind 'mcp_oauth': an MCP server users connect to by signing in
--                     there (OAuth 2.1); `oauth` holds what was discovered about its authorization server and the
--                     client Nemesis registered there. kind 'static_bearer': users paste a token of theirs.
--   user_connections: one user's credential for one connector, encrypted by web-api (NEMESIS_SECRETS_KEY). The
--                     database never holds it in the clear.
--   connector_logins: a user was sent to a connector's authorization server; used once, within minutes.
-- None of it is exposed through Hasura or to the nemesis_api role.
CREATE TABLE IF NOT EXISTS auth.connectors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(64) NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]*$'),
    kind VARCHAR(32) NOT NULL CHECK (kind IN ('mcp_oauth', 'static_bearer')),
    url TEXT NOT NULL CHECK (url ~ '^https?://'),
    description TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    oauth JSONB,
    oauth_client_secret BYTEA,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (name)
);
CREATE TABLE IF NOT EXISTS auth.user_connections (
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    connector_id UUID NOT NULL REFERENCES auth.connectors(id) ON DELETE CASCADE,
    secret BYTEA NOT NULL,
    -- Set while one web-api request renews the access token in SECRET, so that no other renews it too
    refresh_claimed_until TIMESTAMP WITH TIME ZONE,
    connected_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, connector_id)
);
CREATE INDEX IF NOT EXISTS idx_auth_user_connections_connector ON auth.user_connections (connector_id);
CREATE TABLE IF NOT EXISTS auth.connector_logins (
    state_sha256 CHAR(64) PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    connector_id UUID NOT NULL REFERENCES auth.connectors(id) ON DELETE CASCADE,
    code_verifier TEXT NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE OR REPLACE TRIGGER update_auth_roles_updated_at
    BEFORE UPDATE ON auth.roles
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_auth_users_updated_at
    BEFORE UPDATE ON auth.users
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_auth_connectors_updated_at
    BEFORE UPDATE ON auth.connectors
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_auth_user_connections_updated_at
    BEFORE UPDATE ON auth.user_connections
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_projects_updated_at
    BEFORE UPDATE ON projects
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

-- Groups of accounts, to give one grant to many. A group with an oidc_group is filled from the identity provider:
-- at each single sign-on (and on each request with a provider access token that lists the groups), the user's
-- membership of such groups follows the groups their token lists. Grants are given in Nemesis either way: a group
-- that follows a provider group and holds a system-role grant is how the provider's groups decide system roles.
CREATE TABLE IF NOT EXISTS auth.groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL CHECK (btrim(name) <> ''),
    description TEXT NOT NULL DEFAULT '',
    oidc_group VARCHAR(255) UNIQUE CHECK (oidc_group IS NULL OR btrim(oidc_group) <> ''),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_groups_name ON auth.groups (lower(name));
CREATE TABLE IF NOT EXISTS auth.group_members (
    group_id UUID NOT NULL REFERENCES auth.groups(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    added_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_auth_group_members_user ON auth.group_members (user_id);
CREATE OR REPLACE TRIGGER update_auth_groups_updated_at
    BEFORE UPDATE ON auth.groups
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

-- A grant: an account or a group holds one role, of one of two kinds (role_kind):
--   project  a project role in a project, or in every project (project_id NULL: a global access grant, which reaches
--            projects created later too). It holds from starts_at until ends_at (NULL: until the project ends), and
--            while the project is active. With retention_access it also holds during the project's retention, until
--            the data is deleted.
--   system   a system role, Nemesis-wide (project_id NULL, no retention_access). It holds from starts_at until
--            ends_at (NULL: no end). An account's system permissions are those of every system-role grant in force,
--            its own and its groups' (auth.user_permissions).
-- Grants are revoked, not deleted: removing their account or group is the only thing that deletes them, and
-- auth.grant_events keeps their history either way.
CREATE TABLE IF NOT EXISTS auth.grants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,  -- NULL: a global access grant or a system grant
    user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
    group_id UUID REFERENCES auth.groups(id) ON DELETE CASCADE,
    role_id UUID NOT NULL,
    role_kind VARCHAR(16) NOT NULL DEFAULT 'project' CHECK (role_kind IN ('system', 'project')),
    starts_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ends_at TIMESTAMP WITH TIME ZONE,
    retention_access BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    -- Who made the grant or its last change: the history records it
    changed_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    changed_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at TIMESTAMP WITH TIME ZONE,
    CHECK ((user_id IS NULL) <> (group_id IS NULL)),
    CHECK (ends_at IS NULL OR ends_at > starts_at),
    -- A system role is held in no project, and there is no retention outside a project
    CHECK (role_kind = 'project' OR (project_id IS NULL AND NOT retention_access)),
    FOREIGN KEY (role_id, role_kind) REFERENCES auth.roles(id, kind) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_auth_grants_user ON auth.grants (user_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_auth_grants_group ON auth.grants (group_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_auth_grants_project ON auth.grants (project_id);
CREATE INDEX IF NOT EXISTS idx_auth_grants_role ON auth.grants (role_id);

-- Every change to a grant, as it was then: names are copied, so the history reads the same after a project, account,
-- group or role is renamed or removed. Written by the trigger below only, and never changed: it is the access history the
-- project keeps after its data is deleted. role_kind keeps the system roles' history apart from the global access
-- grants' (both have no project).
CREATE TABLE IF NOT EXISTS auth.grant_events (
    id BIGSERIAL PRIMARY KEY,
    grant_id UUID NOT NULL,
    role_kind VARCHAR(16) NOT NULL CHECK (role_kind IN ('system', 'project')),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,  -- NULL: a global access grant or a system grant
    project_name VARCHAR(255),  -- the project's name at the time
    event VARCHAR(16) NOT NULL CHECK (event IN ('granted', 'changed', 'revoked', 'removed')),
    at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor_id UUID,
    actor_name VARCHAR(255),
    subject_kind VARCHAR(16) NOT NULL CHECK (subject_kind IN ('user', 'group')),
    subject_id UUID NOT NULL,
    subject_name VARCHAR(255) NOT NULL,
    role_id UUID NOT NULL,
    role_name VARCHAR(64) NOT NULL,
    starts_at TIMESTAMP WITH TIME ZONE NOT NULL,
    ends_at TIMESTAMP WITH TIME ZONE,
    retention_access BOOLEAN NOT NULL,
    CHECK ((project_id IS NULL) = (project_name IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_auth_grant_events_project ON auth.grant_events (project_id, id);
CREATE INDEX IF NOT EXISTS idx_auth_grant_events_unscoped ON auth.grant_events (role_kind, id) WHERE project_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_auth_grant_events_grant ON auth.grant_events (grant_id, id);

-- 'removed': the grant went with its account or group (or project). Its names are then taken from its last entry:
-- the account or group row is already gone.
CREATE OR REPLACE FUNCTION auth.record_grant_event() RETURNS trigger AS $$
DECLARE
    g auth.grants;
    what TEXT;
    last auth.grant_events;
BEGIN
    IF TG_OP = 'DELETE' THEN
        g := OLD;
        IF g.project_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public.projects WHERE id = g.project_id) THEN
            RETURN NULL;  -- the project itself was deleted, and its history with it
        END IF;
        SELECT * INTO last FROM auth.grant_events WHERE grant_id = g.id ORDER BY id DESC LIMIT 1;
        INSERT INTO auth.grant_events (grant_id, role_kind, project_id, project_name, event, actor_id, actor_name,
                                       subject_kind, subject_id, subject_name, role_id, role_name, starts_at, ends_at,
                                       retention_access)
        VALUES (g.id, g.role_kind, g.project_id, (SELECT name FROM public.projects WHERE id = g.project_id), 'removed', NULL, NULL,
                CASE WHEN g.user_id IS NOT NULL THEN 'user' ELSE 'group' END, COALESCE(g.user_id, g.group_id),
                COALESCE(last.subject_name, ''), g.role_id,
                COALESCE((SELECT name FROM auth.roles WHERE id = g.role_id), last.role_name, ''),
                g.starts_at, g.ends_at, g.retention_access);
        RETURN NULL;
    END IF;
    g := NEW;
    IF TG_OP = 'INSERT' THEN
        what := 'granted';
    ELSIF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
        what := 'revoked';
    ELSIF (OLD.role_id, OLD.starts_at, OLD.ends_at, OLD.retention_access, OLD.revoked_at)
          IS NOT DISTINCT FROM (NEW.role_id, NEW.starts_at, NEW.ends_at, NEW.retention_access, NEW.revoked_at) THEN
        RETURN NULL;
    ELSE
        what := 'changed';
    END IF;
    INSERT INTO auth.grant_events (grant_id, role_kind, project_id, project_name, event, actor_id, actor_name,
                                   subject_kind, subject_id, subject_name, role_id, role_name, starts_at, ends_at,
                                   retention_access)
    VALUES (g.id, g.role_kind, g.project_id, (SELECT name FROM public.projects WHERE id = g.project_id), what, g.changed_by, (SELECT username FROM auth.users WHERE id = g.changed_by),
            CASE WHEN g.user_id IS NOT NULL THEN 'user' ELSE 'group' END, COALESCE(g.user_id, g.group_id),
            COALESCE((SELECT username FROM auth.users WHERE id = g.user_id),
                     (SELECT name FROM auth.groups WHERE id = g.group_id), ''),
            g.role_id, (SELECT name FROM auth.roles WHERE id = g.role_id),
            g.starts_at, g.ends_at, g.retention_access);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE TRIGGER record_grant_event
    AFTER INSERT OR DELETE OR UPDATE OF role_id, starts_at, ends_at, retention_access, revoked_at ON auth.grants
    FOR EACH ROW
    EXECUTE FUNCTION auth.record_grant_event();

-- The history is only appended to. A project's removal takes its history with it (pg_trigger_depth() > 1: the
-- foreign key's cascade); nothing else changes or deletes an entry.
CREATE OR REPLACE FUNCTION auth.reject_grant_event_change() RETURNS trigger AS $$
BEGIN
    IF pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'the grant history is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER reject_grant_event_change
    BEFORE UPDATE OR DELETE ON auth.grant_events
    FOR EACH ROW
    EXECUTE FUNCTION auth.reject_grant_event_change();

-- Tools (libs/common/common/workspaces.py) switched on or off: for the whole deployment, and per project. A tool's
-- permissions count only while it is on in both (auth.project_access), so switching it off hides its data from
-- users at once; the data is kept, and processing goes on. A tool without a row is off: web-api writes the rows at
-- startup and when a project is created.
CREATE TABLE IF NOT EXISTS auth.tool_settings (
    tool VARCHAR(64) PRIMARY KEY CHECK (btrim(tool) <> ''),
    enabled BOOLEAN NOT NULL,
    updated_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS auth.project_tools (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    tool VARCHAR(64) NOT NULL CHECK (btrim(tool) <> ''),
    enabled BOOLEAN NOT NULL,
    updated_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (project_id, tool)
);
-- Where a project's finding alerts go instead of the deployment's destination: an Apprise URL built by web-api from an
-- allowed provider (common.project_alerts). Write-only: it holds the provider's credentials, so no API role reads
-- it; web-api writes it (nemesis_web) and the alerting service reads it through alerting.alert_destination.
CREATE TABLE IF NOT EXISTS auth.project_alert_destinations (
    project_id UUID NOT NULL PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    apprise_url TEXT NOT NULL CHECK (length(apprise_url) BETWEEN 1 AND 8192),
    updated_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- No alert goes out once a project's data is being deleted: its destination (the provider's credentials) goes then
CREATE OR REPLACE FUNCTION auth.drop_alert_destination() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    DELETE FROM auth.project_alert_destinations WHERE project_id = NEW.id;
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS drop_alert_destination ON projects;
CREATE TRIGGER drop_alert_destination AFTER UPDATE OF state ON projects
    FOR EACH ROW WHEN (NEW.state <> 'active') EXECUTE FUNCTION auth.drop_alert_destination();
-- Which of a project's findings are alerted on (its Tools tab; common.alert_filters.AlertFilters): no row, the
-- defaults. web-api writes it (nemesis_web) and the alerting service reads it through alerting.alert_settings.
CREATE TABLE IF NOT EXISTS auth.project_alert_settings (
    project_id UUID NOT NULL PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    minimum_severity INTEGER NOT NULL DEFAULT 4 CHECK (minimum_severity BETWEEN 0 AND 10),
    category_included TEXT[] NOT NULL DEFAULT '{}',
    category_excluded TEXT[] NOT NULL DEFAULT '{}',
    file_path_included_regex TEXT[] NOT NULL DEFAULT '{}',
    file_path_excluded_regex TEXT[] NOT NULL DEFAULT '{}',
    llm_triage_values_to_alert TEXT[] NOT NULL DEFAULT '{true_positive}'
        CHECK (llm_triage_values_to_alert <@ ARRAY['true_positive', 'needs_review', 'false_positive']),
    updated_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- Where the deployment's alerts go (Settings > Alerts): 'alerts' takes the finding alerts of projects without a
-- destination of their own, 'feedback' the file feedback (without one, feedback goes with the alerts). An Apprise URL
-- built by web-api like a project's, and write-only like it: no API role reads it; PROVIDER is shown.
CREATE TABLE IF NOT EXISTS auth.deployment_alert_destinations (
    purpose TEXT NOT NULL PRIMARY KEY CHECK (purpose IN ('alerts', 'feedback')),
    provider TEXT NOT NULL CHECK (length(provider) BETWEEN 1 AND 32),
    apprise_url TEXT NOT NULL CHECK (length(apprise_url) BETWEEN 1 AND 8192),
    updated_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Row filters compare a table's project with the caller's projects
CREATE INDEX IF NOT EXISTS idx_files_project ON files (project_id);
CREATE INDEX IF NOT EXISTS idx_files_enriched_project ON files_enriched (project_id);

-----------------------
-- WHO CAN ACCESS WHAT: THE ONE DEFINITION
-----------------------
-- These views are the only place the access rules are written. Everything that limits what a user sees reads
-- them: the row-level security policies below (web-api's queries), the Hasura permissions
-- (infra/hasura/metadata/tables.yaml) and every service's permission check (common/auth/store.py). They read now()
-- when queried, so a grant that starts, ends or is revoked, a project that ends, or a disabled account applies to
-- the next query, open subscriptions included.

-- The system-role grants in force now, one row per grant and user: a group's grant for each of its members. A grant
-- counts while it isn't revoked, its user is enabled and now is within its dates.
CREATE OR REPLACE VIEW auth.effective_system_grants AS
    SELECT g.id AS grant_id, u.id AS user_id, g.role_id, g.ends_at
    FROM auth.grants g
    LEFT JOIN auth.group_members gm ON gm.group_id = g.group_id
    JOIN auth.users u ON u.id = COALESCE(g.user_id, gm.user_id)
    WHERE g.role_kind = 'system' AND g.revoked_at IS NULL AND NOT u.disabled
      AND g.starts_at <= now() AND (g.ends_at IS NULL OR now() < g.ends_at);

-- The system permissions a user holds now: those of every system-role grant in force, their own and their groups'
CREATE OR REPLACE VIEW auth.user_permissions AS
    SELECT DISTINCT esg.user_id, rp.permission
    FROM auth.effective_system_grants esg
    JOIN auth.role_permissions rp ON rp.role_id = esg.role_id;

-- The project-role grants in force now, one row per user and project they reach: a group's grant for each of its
-- members, a global access grant for every project. A grant counts while it isn't revoked, its user is enabled, now
-- is within its own dates, and its project still holds its data (state 'active'): until the project ends, or with
-- retention_access until the project's data is deleted. access_ends_at is when it stops. System-role grants are not
-- here: they give no project.
CREATE OR REPLACE VIEW auth.effective_grants AS
    SELECT e.grant_id, e.user_id, e.project_id, e.project_name, e.role_id, e.retention_access, e.is_global,
           e.access_ends_at
    FROM (
        SELECT g.id AS grant_id, COALESCE(g.user_id, gm.user_id) AS user_id, p.id AS project_id,
               p.name AS project_name, g.role_id, g.retention_access, g.project_id IS NULL AS is_global, g.starts_at,
               CASE WHEN g.retention_access
                    THEN LEAST(COALESCE(g.ends_at, 'infinity'), p.ends_at + make_interval(days => p.raw_retention_days))
                    ELSE LEAST(COALESCE(g.ends_at, 'infinity'), p.ends_at)
               END AS access_ends_at
        FROM auth.grants g
        LEFT JOIN auth.group_members gm ON gm.group_id = g.group_id
        JOIN projects p ON p.id = g.project_id OR g.project_id IS NULL
        WHERE g.role_kind = 'project' AND g.revoked_at IS NULL AND p.state = 'active'
    ) e
    JOIN auth.users u ON u.id = e.user_id
    WHERE NOT u.disabled AND e.starts_at <= now() AND now() < e.access_ends_at;

-- What each user may do in each project now: the project and tool permissions of the roles of their grants in
-- force, a tool's permissions only while the tool is switched on for the deployment and in the project.
CREATE OR REPLACE VIEW auth.project_access AS
    SELECT DISTINCT eg.user_id, eg.project_id, rp.permission
    FROM auth.effective_grants eg
    JOIN auth.role_permissions rp ON rp.role_id = eg.role_id
    WHERE split_part(rp.permission, ':', 1) = 'project'
       OR (EXISTS (SELECT 1 FROM auth.tool_settings ts
                   WHERE ts.tool = split_part(rp.permission, ':', 1) AND ts.enabled)
           AND EXISTS (SELECT 1 FROM auth.project_tools pt
                       WHERE pt.project_id = eg.project_id AND pt.tool = split_part(rp.permission, ':', 1) AND pt.enabled));

-----------------------
-- CHAT
-----------------------
-- The chatbot's conversations (docs/chatbot.md). Each one belongs to one user and one project, and only that user sees
-- it. The agents service keeps them as nemesis_agents, whose policy (chat_owner, at the end of this file) shows it only
-- the rows of the user its transaction names (nemesis.chat_user_id, set local to the transaction); housekeeping deletes
-- them, and no other role is granted anything. Each turn is also an agent_runs row (trigger_type 'chat'), which holds no text of the chat.
-- Deleted with the project's data (housekeeping), with the user, by the user, and by housekeeping CHAT_RETENTION_DAYS
-- after the chat's last message (0: kept until the project's data is deleted).
CREATE TABLE IF NOT EXISTS chat_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id),
    agent_name VARCHAR(64) NOT NULL DEFAULT 'chatbot' CHECK (btrim(agent_name) <> ''),
    title VARCHAR(200) NOT NULL DEFAULT '',
    -- The page the chat was opened from, {"kind": "file" | "finding", "id": ...}; NULL: none. The model is told its
    -- kind and id on the first turn, never its content
    context JSONB CHECK (context IS NULL OR (jsonb_typeof(context) = 'object' AND context ->> 'kind' IN ('file', 'finding'))),
    -- A chat started from a summary of another: the summary (model output from that chat, so untrusted), given to the
    -- model on the first turn. from_session_id is a record, not a foreign key: the other chat may be deleted
    from_session_id UUID,
    summary TEXT,
    -- What the chat's turns spent, and the size of the last model request (its input tokens), which the chatbot's
    -- max_context_tokens is checked against before each turn
    input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens BIGINT NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    cost NUMERIC NOT NULL DEFAULT 0 CHECK (cost >= 0),
    cost_estimated BOOLEAN NOT NULL DEFAULT FALSE,  -- part of it from the model's price, LiteLLM reported none
    cost_incomplete BOOLEAN NOT NULL DEFAULT FALSE,  -- some request's cost is not known at all
    last_context_tokens INTEGER NOT NULL DEFAULT 0 CHECK (last_context_tokens >= 0),
    -- Set once a tool call of the chat read untrusted content (common.agent_policy.CONTENT_TOOLS), or the chat started
    -- from a summary of one that had: the user's connector tools are withheld for the rest of the chat. Never cleared
    connectors_withheld BOOLEAN NOT NULL DEFAULT FALSE,
    connectors_withheld_at TIMESTAMP WITH TIME ZONE,
    connectors_withheld_reason TEXT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,  -- the last turn's (retention counts from it)
    UNIQUE (id, project_id),  -- for chat_messages' foreign key
    CHECK (connectors_withheld = (connectors_withheld_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_chat_sessions_user ON chat_sessions (user_id, project_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_chat_sessions_updated ON chat_sessions (updated_at);

-- One turn of a chat: what the user asked, the answer, and the turn's messages as the agent runtime keeps them
-- (Pydantic AI's serialized ModelMessages), which the next turns are given as the history. A failed turn is kept for
-- display with no messages: it is not part of the history. In the session's project (the foreign key holds both).
CREATE TABLE IF NOT EXISTS chat_messages (
    id BIGSERIAL PRIMARY KEY,
    session_id UUID NOT NULL,
    project_id UUID NOT NULL REFERENCES projects(id),
    sequence INTEGER NOT NULL CHECK (sequence >= 1),
    status VARCHAR(16) NOT NULL CHECK (status IN ('succeeded', 'failed')),
    message TEXT NOT NULL,
    reply TEXT NOT NULL DEFAULT '',
    tools JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(tools) = 'array'),  -- each call: tool, short argument summary, ok
    model_messages JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(model_messages) = 'array'),
    usage JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(usage) = 'object'),
    error_code VARCHAR(32),
    error TEXT,
    run_id UUID REFERENCES agent_runs(id) ON DELETE SET NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (session_id, sequence),
    FOREIGN KEY (session_id, project_id) REFERENCES chat_sessions (id, project_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_chat_messages_run ON chat_messages (run_id) WHERE run_id IS NOT NULL;

-----------------------
-- DOCUMENT SEARCH
-----------------------
-- Full-text search over plaintext chunks, newest files first, one (the first matching) chunk per file.
-- Scale: matching is done on (object_id, chunk_number) only, so the content of the many matching
-- chunks is not carried through the sort; only the max_results winners are joined back for content.
CREATE OR REPLACE FUNCTION public.search_documents(
    search_query text,
    path_pattern text DEFAULT NULL,
    agent_pattern text DEFAULT NULL,
    project_id uuid DEFAULT NULL,
    start_date timestamp with time zone DEFAULT NULL,
    end_date timestamp with time zone DEFAULT NULL,
    max_results integer DEFAULT 100,
    source_pattern text DEFAULT NULL,
    -- Filled in by Hasura with the caller's session (functions.yaml: session_argument). Direct SQL callers leave it
    -- out and search everything.
    hasura_session json DEFAULT NULL
) RETURNS SETOF document_search_results
STABLE
LANGUAGE sql
AS $$
    WITH matches AS (
        SELECT pc.object_id, MIN(pc.chunk_number) AS chunk_number
        FROM plaintext_content pc
        WHERE pc.content_vector @@ plainto_tsquery('simple', search_query)
        GROUP BY pc.object_id
    ),
    top_files AS (
        SELECT m.object_id, m.chunk_number, ef.file_name, ef.path, ef.extension, ef.project_id, ef.agent_id, ef.source,
               ef."timestamp"::timestamp with time zone AS "timestamp"
        FROM matches m
        JOIN files_enriched ef ON ef.object_id = m.object_id
        WHERE
            (path_pattern IS NULL OR ef.path LIKE path_pattern)
            AND (agent_pattern IS NULL OR ef.agent_id LIKE agent_pattern)
            AND (search_documents.project_id IS NULL OR ef.project_id = search_documents.project_id)
            AND (start_date IS NULL OR ef."timestamp" >= start_date)
            AND (end_date IS NULL OR ef."timestamp" <= end_date)
            AND (source_pattern IS NULL OR ef.source LIKE source_pattern)
            -- A user's search covers the projects where they may read files' content only, before the limit:
            -- otherwise the newest matches of other projects would use up max_results and be dropped afterwards by
            -- Hasura's row filter
            AND (
                hasura_session IS NULL
                OR hasura_session ->> 'x-hasura-role' = 'admin'
                OR (
                    ef.project_id IN (
                        SELECT pa.project_id FROM auth.project_access pa
                        WHERE pa.user_id = (hasura_session ->> 'x-hasura-user-id')::uuid
                          AND pa.permission = 'files:View'
                    )
                    -- and the projects this request may see (the active project, when one is chosen)
                    AND ef.project_id = ANY ((hasura_session ->> 'x-hasura-projects')::uuid[])
                )
            )
        ORDER BY ef."timestamp" DESC
        LIMIT max_results
    )
    SELECT
        t.object_id,
        t.chunk_number,
        pc.content,
        pc.content_vector,
        t.file_name,
        t.path,
        t.extension,
        t.project_id,
        t.agent_id,
        t.source,
        t."timestamp"
    FROM top_files t
    JOIN plaintext_content pc ON pc.object_id = t.object_id AND pc.chunk_number = t.chunk_number
    ORDER BY t."timestamp" DESC;
$$;

-----------------------
-- ROW-LEVEL SECURITY FOR web-api
-----------------------
-- web-api runs the queries of a request as nemesis_api, a role that sees only the rows of the caller's projects.
-- It says who the caller is with two settings, local to the transaction:
--   nemesis.user_id         the user's id
--   nemesis.token_projects  a JSON array of project ids when the caller's API token is limited to some projects
-- Without nemesis.user_id (not set, or the transaction that set it has ended) no row is visible: a query that
-- forgets to say who is asking gets nothing, not everything.
--
-- The other services' roles see every row of the tables they are granted (WHO MAY DO WHAT, at the end of this file).

-- The projects where the caller holds PERMISSION now (any permission when NULL), as an array: the rule of
-- auth.project_access, within the caller's token limit. SECURITY DEFINER: nemesis_api can't read the auth schema
-- itself.
CREATE OR REPLACE FUNCTION auth.current_projects(wanted text DEFAULT NULL) RETURNS uuid[]
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    -- An unset setting reads as NULL or '' (after a transaction that set it): both mean "not given"
    SELECT COALESCE(array_agg(DISTINCT pa.project_id), '{}')
    FROM auth.project_access pa,
         (SELECT NULLIF(current_setting('nemesis.user_id', true), '')::uuid AS user_id,
                 NULLIF(current_setting('nemesis.token_projects', true), '')::jsonb AS token_projects) caller
    WHERE pa.user_id = caller.user_id
      AND (wanted IS NULL OR pa.permission = wanted)
      AND (caller.token_projects IS NULL
           OR pa.project_id IN (SELECT jsonb_array_elements_text(caller.token_projects)::uuid))
$$;
REVOKE ALL ON FUNCTION auth.current_projects(text) FROM PUBLIC;
GRANT USAGE ON SCHEMA auth TO nemesis_api;
GRANT EXECUTE ON FUNCTION auth.current_projects(text) TO nemesis_api;

GRANT USAGE ON SCHEMA public, chromium, dpapi TO nemesis_api;

-- Every table of project data, with the tool permission that reads it: a row is visible (and, where web-api writes
-- the table, writable) when the caller holds that permission in the row's project. What a write needs beyond that
-- (uploading, tagging, running an enrichment) the route checks in the project it writes to.
-- projects/web_api/tests/test_hasura_metadata.py holds the same table for the GraphQL permissions and fails when the
-- two differ. (SELECT auth.current_projects(...)) is evaluated once per query, not per row.
DO $$
DECLARE
    t regclass;
    readable_with text;
    writable boolean;
BEGIN
    FOR t, readable_with, writable IN SELECT * FROM (VALUES
        ('files'::regclass, 'files:List', true),
        ('files_enriched'::regclass, 'files:List', true),
        ('container_processing'::regclass, 'files:List', false),
        ('workflows'::regclass, 'files:List', false),
        ('file_listings'::regclass, 'files:List', false),
        ('file_linkings'::regclass, 'files:List', false),
        ('files_view_history'::regclass, 'files:List', true),
        ('files_feedback'::regclass, 'files:List', true),
        ('enrichments'::regclass, 'files:View', true),
        ('transforms'::regclass, 'files:View', true),
        ('plaintext_content'::regclass, 'files:View', true),
        ('findings'::regclass, 'findings:List', true),
        ('findings_triage_history'::regclass, 'findings:List', true),
        ('chromium.history'::regclass, 'credentials:ViewChromium', true),
        ('chromium.downloads'::regclass, 'credentials:ViewChromium', true),
        ('chromium.logins'::regclass, 'credentials:ViewChromium', true),
        ('chromium.cookies'::regclass, 'credentials:ViewChromium', true),
        ('chromium.state_keys'::regclass, 'credentials:ViewChromium', true),
        ('chromium.chrome_keys'::regclass, 'credentials:ViewChromium', true),
        ('dpapi.masterkeys'::regclass, 'credentials:ViewDpapi', true),
        ('dpapi.domain_backup_keys'::regclass, 'credentials:ViewDpapi', true),
        ('dpapi.system_credentials'::regclass, 'credentials:ViewDpapi', true),
        ('yara_rules'::regclass, 'yara:View', false)
    ) AS rules
    LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS project_access ON %s', t);
        IF writable THEN
            EXECUTE format(
                'CREATE POLICY project_access ON %s FOR ALL TO nemesis_api '
                'USING (project_id = ANY ((SELECT auth.current_projects(%L))::uuid[])) '
                'WITH CHECK (project_id = ANY ((SELECT auth.current_projects(%L))::uuid[]))',
                t, readable_with, readable_with);
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO nemesis_api', t);
        ELSE
            -- Written by the pipeline only: the API reads it
            EXECUTE format(
                'CREATE POLICY project_access ON %s FOR SELECT TO nemesis_api '
                'USING (project_id = ANY ((SELECT auth.current_projects(%L))::uuid[]))', t, readable_with);
            EXECUTE format('GRANT SELECT ON %s TO nemesis_api', t);
        END IF;
    END LOOP;
END
$$;

-- A project's own row (its description, its dates) is visible to those who hold any permission in it
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS project_access ON projects;
CREATE POLICY project_access ON projects FOR SELECT TO nemesis_api
    USING (id = ANY ((SELECT auth.current_projects())::uuid[]));
GRANT SELECT ON projects, project_lifecycle TO nemesis_api;

-- Finding an object by the ID of something derived from it (web-api checks a download against the caller's projects)
CREATE INDEX IF NOT EXISTS idx_transforms_transform_object_id ON transforms (transform_object_id);

-- The list of tag names, shared by every project (no project column, no row-level security): readable, and a name
-- can be added (the MCP server's tag_file adds the names it tags a file with, as the web interface does)
GRANT SELECT, INSERT ON file_tags TO nemesis_api;


-----------------------
-- PROJECT DATA: every row names its project, and a closed project takes no more
-----------------------
-- The tables below hold project data (libs/common/common/data_registry.py lists them, and a test keeps the two
-- lists the same). Housekeeping deletes a project's rows from each by its project_id column.

-- One row per project and stage ('raw', 'retained'): how the deletion of its data went. Kept with the project after
-- its data is gone. It holds no counts, names or messages: nothing in it describes the data.
CREATE TABLE IF NOT EXISTS project_expunge_runs (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    stage TEXT NOT NULL CHECK (stage IN ('raw', 'retained')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error_class TEXT,
    -- The step the expunge has reached (housekeeping's EXPUNGE_STEPS), so a restarted run resumes there; 'done' once
    -- the stage is finished and verified
    step TEXT NOT NULL DEFAULT 'cancel_workflows',
    started_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMP WITH TIME ZONE,
    -- Set when every store of project data (common/data_registry.py STORES) reported nothing of the project left
    verified_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (project_id, stage)
);

-- Housekeeping's cleanup runs, in one row: when the last one started, succeeded and failed (the kind of error only).
-- Housekeeping makes the row at startup, so a cleanup that never succeeds goes stale too. Its /metrics and
-- /cleanup-status read it, each replica judging staleness by its own CLEANUP_SCHEDULE.
CREATE TABLE IF NOT EXISTS housekeeping_status (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    first_seen_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_started_at TIMESTAMP WITH TIME ZONE,
    last_succeeded_at TIMESTAMP WITH TIME ZONE,
    last_failed_at TIMESTAMP WITH TIME ZONE,
    last_error_class TEXT
);

-- The key each project's stored objects are encrypted with (S3 SSE-C, AES-256), wrapped with a key derived from
-- NEMESIS_SECRETS_KEY (common/object_keys.py); only web-api unwraps it. Created with the project's first upload.
-- Deleting the row is what makes the project's objects unreadable, wherever a copy of them is kept (crypto-erasure):
-- housekeeping does it once the objects themselves are deleted. A closed project gets no new key (the fence below).
CREATE TABLE IF NOT EXISTS project_keys (
    project_id UUID NOT NULL PRIMARY KEY REFERENCES projects(id),
    wrapped_key BYTEA NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Rows that describe a file or a finding take its project. Whatever the writer sent is replaced, so a row can't
-- name another project than its file's, when it is inserted or when its project_id column is updated.
CREATE OR REPLACE FUNCTION set_project_from_file() RETURNS trigger AS $$
BEGIN
    NEW.project_id := (SELECT fe.project_id FROM files_enriched fe WHERE fe.object_id = NEW.object_id);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE FUNCTION set_project_from_finding() RETURNS trigger AS $$
BEGIN
    NEW.project_id := (SELECT f.project_id FROM findings f WHERE f.finding_id = NEW.finding_id);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

-- The fence: once housekeeping has claimed a project (projects.state is no longer 'active'), nothing can add or
-- change its data, so work that was still running can't put back what was deleted. A project that has only ended
-- (still 'active' in state, in its retention) keeps accepting the results of work in progress.
-- SQLSTATE NM001 lets a service tell this refusal from a failure (common/project_gate.py). The message names no
-- project: it ends up in logs.
-- Changes made by another trigger or by a foreign key's ON DELETE action (pg_trigger_depth() > 1) pass: the statement
-- that caused them was checked, and housekeeping's own deletes must be able to cascade.
CREATE OR REPLACE FUNCTION reject_closed_project() RETURNS trigger AS $$
DECLARE
    project_state TEXT;
BEGIN
    IF pg_trigger_depth() > 1 THEN
        RETURN NEW;
    END IF;
    SELECT state INTO project_state FROM public.projects WHERE id = NEW.project_id;
    IF project_state IS NOT NULL AND project_state <> 'active' THEN
        RAISE EXCEPTION 'the project is closed: its data is being deleted or is gone' USING ERRCODE = 'NM001';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

-- BEFORE triggers run in name order: a_set_project fills the column, then b_reject_closed_project reads it.
DO $$
DECLARE
    t regclass;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'enrichments', 'transforms', 'findings', 'files_feedback', 'files_view_history', 'plaintext_content'
    ]::regclass[]
    LOOP
        EXECUTE format(
            'CREATE OR REPLACE TRIGGER a_set_project BEFORE INSERT OR UPDATE OF project_id ON %s '
            'FOR EACH ROW EXECUTE FUNCTION set_project_from_file()', t);
    END LOOP;
    EXECUTE 'CREATE OR REPLACE TRIGGER a_set_project BEFORE INSERT OR UPDATE OF project_id ON findings_triage_history '
            'FOR EACH ROW EXECUTE FUNCTION set_project_from_finding()';

    FOREACH t IN ARRAY ARRAY[
        'files', 'files_enriched', 'enrichments', 'transforms', 'findings', 'findings_triage_history',
        'files_feedback', 'files_view_history', 'plaintext_content', 'workflows', 'container_processing',
        'archive_worker_requests', 'file_listings', 'file_linkings', 'project_keys', 'mcp_actions', 'yara_rules',
        'chromium.history', 'chromium.downloads', 'chromium.state_keys', 'chromium.chrome_keys',
        'chromium.logins', 'chromium.cookies',
        'dpapi.masterkeys', 'dpapi.domain_backup_keys', 'dpapi.system_credentials'
    ]::regclass[]
    LOOP
        EXECUTE format(
            'CREATE OR REPLACE TRIGGER b_reject_closed_project BEFORE INSERT OR UPDATE ON %s '
            'FOR EACH ROW EXECUTE FUNCTION reject_closed_project()', t);
    END LOOP;
    -- Agent runs and batches: a closed project takes no new ones. The rows there may still change (a running run
    -- ends, a queued one is cancelled) until they are deleted with the project: what a run writes is fenced above.
    EXECUTE 'CREATE OR REPLACE TRIGGER b_reject_closed_project BEFORE INSERT ON agent_runs '
            'FOR EACH ROW EXECUTE FUNCTION reject_closed_project()';
    EXECUTE 'CREATE OR REPLACE TRIGGER b_reject_closed_project BEFORE INSERT ON agent_batches '
            'FOR EACH ROW EXECUTE FUNCTION reject_closed_project()';
    -- Chats likewise: no new chat or turn (a session's totals may still change until it is deleted)
    EXECUTE 'CREATE OR REPLACE TRIGGER b_reject_closed_project BEFORE INSERT ON chat_sessions '
            'FOR EACH ROW EXECUTE FUNCTION reject_closed_project()';
    EXECUTE 'CREATE OR REPLACE TRIGGER b_reject_closed_project BEFORE INSERT ON chat_messages '
            'FOR EACH ROW EXECUTE FUNCTION reject_closed_project()';

    -- Housekeeping deletes by project_id; the other tables already have an index that starts with it
    FOREACH t IN ARRAY ARRAY[
        'enrichments', 'transforms', 'findings', 'findings_triage_history', 'files_feedback',
        'files_view_history', 'plaintext_content', 'workflows', 'container_processing', 'chromium.chrome_keys',
        'mcp_actions', 'agent_runs', 'agent_batches', 'chat_sessions', 'chat_messages'
    ]::regclass[]
    LOOP
        EXECUTE format(
            'CREATE INDEX IF NOT EXISTS %I ON %s (project_id)', 'idx_' || replace(t::text, '.', '_') || '_project', t);
    END LOOP;
END
$$;

-----------------------
-- THE ALERTING SERVICE
-----------------------
-- alerting sends findings and feedback to alert channels outside Nemesis. It logs in as nemesis_alerting, which is
-- granted no table: it may only call the functions of the alerting schema, which hand it what an alert says, of the
-- projects whose alerts may go out now (alerting.alerts_on). Feedback and LLM triage entries of a project whose
-- alerts are off are marked handled and never handed over; those of a closed project are left for its deletion.
-- 'alerts' is common.workspaces.ALERTS (projects/alerting/tests/test_alerting_schema.py checks it).
CREATE SCHEMA IF NOT EXISTS alerting;
REVOKE ALL ON SCHEMA alerting FROM PUBLIC;
GRANT USAGE ON SCHEMA alerting TO nemesis_alerting;

-- Whether alerts may go out for project P: switched on for the deployment and in the project, and the project still
-- holds its data (the rule of common.auth.access.switched_on)
CREATE OR REPLACE FUNCTION alerting.alerts_on(p uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT COALESCE((SELECT ts.enabled FROM auth.tool_settings ts WHERE ts.tool = 'alerts'), FALSE)
       AND COALESCE((SELECT pt.enabled FROM auth.project_tools pt WHERE pt.project_id = p AND pt.tool = 'alerts'), FALSE)
       AND COALESCE((SELECT pr.state = 'active' FROM projects pr WHERE pr.id = p), FALSE)
$$;

-- The name of project P, for an alert's text; NULL unless its alerts may go out
CREATE OR REPLACE FUNCTION alerting.project_name(p uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT pr.name FROM projects pr WHERE pr.id = p AND alerting.alerts_on(p)
$$;

-- The Apprise URL project P's finding alerts go to instead of the deployment's destination; NULL when it has none
CREATE OR REPLACE FUNCTION alerting.alert_destination(p uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT d.apprise_url FROM auth.project_alert_destinations d WHERE d.project_id = p
$$;

-- The Apprise URL the deployment's alerts of PURPOSE ('alerts' or 'feedback') go to; NULL when none is set
CREATE OR REPLACE FUNCTION alerting.deployment_destination(purpose text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT d.apprise_url FROM auth.deployment_alert_destinations d WHERE d.purpose = deployment_destination.purpose
$$;

-- Which of project P's findings are alerted on (its Tools tab); no row when it keeps the defaults
CREATE OR REPLACE FUNCTION alerting.alert_settings(p uuid)
RETURNS TABLE (minimum_severity integer, category_excluded text[], category_included text[],
               file_path_excluded_regex text[], file_path_included_regex text[], llm_triage_values_to_alert text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT s.minimum_severity, s.category_excluded, s.category_included, s.file_path_excluded_regex,
           s.file_path_included_regex, s.llm_triage_values_to_alert
    FROM auth.project_alert_settings s WHERE s.project_id = p
$$;

-- File feedback not alerted on yet, oldest first, at most MAX_ROWS
CREATE OR REPLACE FUNCTION alerting.pending_feedback(max_rows integer)
RETURNS TABLE (object_id uuid, project_id uuid, username text, missing_parser boolean, missing_file_viewer boolean,
               sensitive_info_not_detected boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
#variable_conflict use_column
BEGIN
    UPDATE files_feedback ff SET alert_sent = true
    FROM projects pr
    WHERE ff.alert_sent = false AND pr.id = ff.project_id AND pr.state = 'active'
      AND NOT alerting.alerts_on(ff.project_id);
    RETURN QUERY
        SELECT ff.object_id, ff.project_id, ff.username::text, ff.missing_parser, ff.missing_file_viewer,
               ff.sensitive_info_not_detected
        FROM files_feedback ff
        WHERE ff.alert_sent = false AND alerting.alerts_on(ff.project_id)
        ORDER BY ff."timestamp", ff.object_id
        LIMIT max_rows;
END
$$;

-- Marks the feedback on file OBJECT alerted on; false when there was none pending
CREATE OR REPLACE FUNCTION alerting.mark_feedback_sent(object uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    UPDATE files_feedback ff SET alert_sent = true
    WHERE ff.object_id = object AND ff.alert_sent = false AND alerting.alerts_on(ff.project_id);
    RETURN FOUND;
END
$$;

-- Claims LLM triage entries not alerted on yet, oldest first, at most MAX_ROWS (each is claimed once, by one
-- caller), and returns those of projects whose alerts may go out, with what the alert says of the finding
CREATE OR REPLACE FUNCTION alerting.claim_triaged_findings(max_rows integer)
RETURNS TABLE (triage_id bigint, finding_id bigint, value text, confidence real, finding_name text,
               object_id uuid, category text, severity integer, origin_name text, file_path text, project_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
#variable_conflict use_column
BEGIN
    RETURN QUERY
        WITH claimed AS (
            UPDATE findings_triage_history h SET alerted_at = now()
            WHERE h.id IN (
                SELECT h2.id FROM findings_triage_history h2 JOIN projects pr ON pr.id = h2.project_id
                WHERE h2.automated AND h2.alerted_at IS NULL AND pr.state = 'active'
                ORDER BY h2.id
                LIMIT max_rows
                FOR UPDATE OF h2 SKIP LOCKED)
            RETURNING h.id, h.finding_id, h.value, h.confidence, h.project_id)
        SELECT c.id, c.finding_id, c.value::text, c.confidence, f.finding_name::text, f.object_id,
               f.category::text, f.severity, f.origin_name::text, f.file_path, c.project_id
        FROM claimed c JOIN findings f ON f.finding_id = c.finding_id
        WHERE alerting.alerts_on(c.project_id)
        ORDER BY c.id;
END
$$;

-- Claims the alert held for finding FID's LLM triage when it is still owed (its triage run was cancelled) and returns
-- the finding: it has never been triaged, no triage run of it is queued or running (an editor's test run doesn't
-- count: it triages nothing without a person's approval), its project's alerts may go out,
-- its category is not one of EXCLUDED_CATEGORIES (those LLM triage never takes: they were alerted at once), and the
-- released alert has not been claimed yet (findings.triage_release_alerted_at). Each finding is claimed once, by one
-- caller: the row is locked by the UPDATE and a concurrent caller finds the column set. No row otherwise, and nothing
-- is set. raw_data holds only what the alert says of a secret-scanner finding: the rule that matched and the
-- validation outcome.
CREATE OR REPLACE FUNCTION alerting.claim_untriaged_finding(fid bigint, excluded_categories text[])
RETURNS TABLE (finding_id bigint, finding_name text, category text, severity integer, origin_name text,
               raw_data jsonb, object_id uuid, file_path text, project_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
#variable_conflict use_column
BEGIN
    RETURN QUERY
        WITH claimed AS (
            UPDATE findings f SET triage_release_alerted_at = now()
            WHERE f.finding_id = fid
              AND f.triage_release_alerted_at IS NULL
              AND f.triage_id IS NULL
              AND NOT (f.category::text = ANY (COALESCE(excluded_categories, '{}'::text[])))
              AND NOT EXISTS (SELECT 1 FROM findings_triage_history h WHERE h.finding_id = f.finding_id)
              AND NOT EXISTS (SELECT 1 FROM agent_runs r WHERE r.finding_id = f.finding_id
                              AND r.status IN ('queued', 'running') AND r.definition_snapshot->>'output_handler' = 'triage'
                              AND r.trigger_type <> 'test')
              AND alerting.alerts_on(f.project_id)
            RETURNING f.finding_id, f.finding_name, f.category, f.severity, f.origin_name, f.raw_data, f.object_id,
                      f.file_path, f.project_id)
        SELECT c.finding_id, c.finding_name::text, c.category::text, c.severity, c.origin_name::text,
               CASE WHEN jsonb_typeof(c.raw_data -> 'match') = 'object' THEN
                   jsonb_build_object('match', jsonb_strip_nulls(jsonb_build_object(
                       'rule_name', c.raw_data -> 'match' -> 'rule_name',
                       'rule_id', c.raw_data -> 'match' -> 'rule_id',
                       'validation_result',
                       CASE WHEN jsonb_typeof(c.raw_data -> 'match' -> 'validation_result') = 'object'
                                 AND c.raw_data -> 'match' -> 'validation_result' <> '{}'::jsonb
                            THEN jsonb_build_object('status', COALESCE(
                                c.raw_data -> 'match' -> 'validation_result' -> 'status', '"undetermined"'::jsonb))
                       END)))
               ELSE '{}'::jsonb END,
               c.object_id, c.file_path, c.project_id
        FROM claimed c;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA alerting FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA alerting TO nemesis_alerting;


-----------------------
-- THE AGENTS SERVICE
-----------------------
-- The agents service (nemesis_agents, WHO MAY DO WHAT below) changes Nemesis data only through web-api's MCP tools.
-- What it does outside the agents' tables that is not an MCP call is a function here, each doing one narrow thing:
-- two writes (a failed triage's entry, the revocation of the agents' service accounts' tokens) and two reads of
-- mcp_actions it is not granted.
CREATE SCHEMA IF NOT EXISTS agents;
REVOKE ALL ON SCHEMA agents FROM PUBLIC;
GRANT USAGE ON SCHEMA agents TO nemesis_agents;

-- The finding-validator's failure handler (agents/builtin/hooks.py triage_failed): a `not_triaged` triage entry for
-- the finding of RUN_ID, a triage run that ended failed (or refused for budget), so that alerting, which holds the
-- finding's alert until its triage entry, sends it. It can't go through triage_finding: web-api takes a run's token
-- only while the run is running, and the run often failed because it couldn't call tools. Written only when the run
-- exists, is not a test run (an editor's draft: it writes nothing without a person's approval), its definition
-- snapshot's output_handler is `triage`, it has a finding, and neither this function nor one
-- of the run's MCP actions has written a triage entry of that finding yet; under the username the run's other
-- entries take (a triggered run's: its service account, `triage-agent` when it names none; else whoever started it),
-- automated, confidence 0, EXPLANATION cut to the column. Returns the entry's id, or NULL when nothing was written.
CREATE OR REPLACE FUNCTION agents.record_triage_failure(run_id uuid, explanation text) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    r record;
    entry bigint;
BEGIN
    SELECT a.id, a.finding_id, a.started_by, a.definition_snapshot INTO r
    FROM agent_runs a
    WHERE a.id = record_triage_failure.run_id
      AND a.status IN ('failed', 'budget_exceeded')
      AND a.definition_snapshot->>'output_handler' = 'triage'
      AND a.trigger_type <> 'test'
      AND a.finding_id IS NOT NULL
      AND a.triage_failure_id IS NULL
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    IF EXISTS (SELECT 1 FROM findings_triage_history h JOIN mcp_actions m ON m.id = h.action_id
               WHERE h.finding_id = r.finding_id AND m.agent_run_id = r.id) THEN
        RETURN NULL;
    END IF;
    INSERT INTO findings_triage_history
        (finding_id, username, value, explanation, confidence, true_positive_context, automated)
    VALUES (
        r.finding_id,
        CASE WHEN r.started_by = 'trigger'
             THEN COALESCE(NULLIF(r.definition_snapshot->>'service_account', ''), 'triage-agent')
             ELSE r.started_by END,
        'not_triaged',
        left(record_triage_failure.explanation, 5000),
        0.0,
        NULL,
        TRUE)
    RETURNING id INTO entry;
    UPDATE agent_runs SET triage_failure_id = entry WHERE id = r.id;
    RETURN entry;
END
$$;

-- D17 (common.auth.agent_accounts), at the service's start: revoke the active API tokens of the agents' service
-- accounts (triage-agent, and every service account a definition names), as a revocation in the web interface does.
-- Only service accounts: no person's token. Returns (username, token id) for each. The caller takes
-- AGENT_ACCOUNTS_LOCK first, in the same transaction.
CREATE OR REPLACE FUNCTION agents.revoke_agent_account_tokens() RETURNS TABLE (username text, token_id uuid)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    UPDATE auth.api_tokens t SET revoked_at = now()
    FROM auth.users u
    WHERE u.id = t.user_id AND u.kind = 'service'
      AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())
      AND lower(u.username) IN (
          SELECT 'triage-agent'
          UNION SELECT lower(d.service_account) FROM agent_definitions d WHERE d.service_account IS NOT NULL)
    RETURNING u.username::text, t.id
$$;

-- web-api's run_agent tool, when it starts a run a person approved, says so with the action's id
-- (X-Nemesis-Approved-Action), since the agent run that asked for it may have ended by then. The agents service
-- believes it only when this finds that action approved and running now: a run_agent action, queued for approval and
-- approved (status still pending, decided_at set: web-api's claim, just before it starts the run), asked for by
-- REQUESTER through the agent run PARENT_RUN, in PROJECT, for AGENT. Only a yes or no: nemesis_agents reads nothing
-- else of mcp_actions, the arguments included.
CREATE OR REPLACE FUNCTION agents.approved_run_agent_action(
    action_id bigint, parent_run uuid, requester uuid, project uuid, agent text
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM mcp_actions m
        WHERE m.id = approved_run_agent_action.action_id
          AND m.tool_name = 'run_agent'
          AND m.policy = 'approve'
          AND m.status = 'pending'
          AND m.decided_at IS NOT NULL
          AND m.decided_by_user_id IS NOT NULL
          AND m.agent_run_id = approved_run_agent_action.parent_run
          AND m.user_id = approved_run_agent_action.requester
          AND m.project_id = approved_run_agent_action.project
          AND m.arguments->>'agent' = approved_run_agent_action.agent)
$$;

-- How many writes each agent has waiting in the approval queue, counted as web-api counts them against
-- MCP_MAX_PENDING_ACTIONS (web_api/mcp/actions.py _WAITING: waiting for a decision, not yet claimed, or for an
-- upload's bytes, and not yet overdue). The dispatcher holds the queued runs of an agent at the cap. One row per agent
-- with any; only the counts: nemesis_agents reads nothing else of mcp_actions.
CREATE OR REPLACE FUNCTION agents.waiting_action_counts() RETURNS TABLE (agent_name text, waiting bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT m.agent_name::text, count(*)
    FROM mcp_actions m
    WHERE m.agent_name IS NOT NULL
      AND m.expires_at > now()
      AND ((m.status = 'pending' AND m.policy = 'approve' AND m.decided_at IS NULL) OR m.status = 'awaiting_upload')
    GROUP BY m.agent_name
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA agents FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA agents TO nemesis_agents;


-----------------------
-- WHO MAY DO WHAT
-----------------------
-- Each service's login role is granted what its code does, and nothing else: docs/database_roles.md has the matrix
-- and the reason for each grant, and libs/common/tests/test_database_roles_postgres.py fails when the two differ.
-- Every table, view, sequence and function is nemesis's; no runtime role owns, creates or alters anything here but
-- nemesis_dapr (the dapr schema) and nemesis_hasura (hdb_catalog). Triggers that change other tables run as their
-- owner (SECURITY DEFINER), so a role writing a table needs no rights on what its triggers keep in step.
-- Last in this file: it names every table above.

GRANT USAGE ON SCHEMA public TO nemesis_web, nemesis_enrichment, nemesis_conversion, nemesis_decompiler,
    nemesis_housekeeping, nemesis_agents, nemesis_hasura;
GRANT USAGE ON SCHEMA auth TO nemesis_web, nemesis_enrichment, nemesis_agents, nemesis_hasura;
GRANT USAGE ON SCHEMA chromium, dpapi TO nemesis_enrichment, nemesis_housekeeping, nemesis_hasura;
GRANT USAGE ON SCHEMA dapr TO nemesis_housekeeping;
-- housekeeping: an expunged project's workflow state
GRANT SELECT, DELETE ON dapr.dapr_state TO nemesis_housekeeping;

-- web-api outside a request (nemesis_web): accounts, sign-in, grants, projects and their settings, the MCP actions,
-- the imports it reports and releases object keys for, its requests to the archive worker, the object keys, and the
-- deletion of every workflow row in a full wipe
GRANT SELECT, INSERT, UPDATE ON projects, mcp_actions TO nemesis_web;
GRANT SELECT ON project_lifecycle, project_expunge_runs, agent_definitions, container_processing TO nemesis_web;
GRANT SELECT, INSERT, DELETE ON archive_worker_requests TO nemesis_web;
GRANT SELECT, INSERT ON project_keys TO nemesis_web;
GRANT DELETE ON workflows TO nemesis_web;
-- an MCP call with an agent run's delegated token: the run, its agent's switches and the global pause
-- (web_api/mcp/caller.py); never a run's input or output
GRANT SELECT (id, agent_name, status, principal_user_id, project_id, trigger_type, definition_snapshot) ON agent_runs
    TO nemesis_web;
GRANT SELECT (id, paused) ON agent_global_pause TO nemesis_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON auth.users, auth.roles, auth.grants, auth.groups, auth.cli_codes,
    auth.project_alert_destinations, auth.deployment_alert_destinations, auth.connectors, auth.user_connections
    TO nemesis_web;
GRANT SELECT, INSERT, UPDATE ON auth.api_tokens, auth.cli_logins, auth.tool_settings, auth.project_tools,
    auth.project_alert_settings TO nemesis_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON auth.login_failures TO nemesis_web;
GRANT SELECT, INSERT, DELETE ON auth.role_permissions, auth.group_members, auth.sessions, auth.delegated_tokens,
    auth.cli_access_tokens, auth.oidc_logins, auth.sso_codes, auth.operations_passes, auth.connector_logins
    TO nemesis_web;
GRANT SELECT ON auth.grant_events, auth.project_access, auth.effective_grants, auth.effective_system_grants,
    auth.user_permissions TO nemesis_web;

-- file-enrichment (nemesis_enrichment): the pipeline's results, the imports of archives and disk images it runs and
-- its listing requests to the archive worker, the file-linking tables, workflow tracking, YARA rule sets, Chromium
-- and DPAPI data
GRANT SELECT, INSERT, UPDATE ON container_processing TO nemesis_enrichment;
GRANT SELECT, INSERT, DELETE ON archive_worker_requests TO nemesis_enrichment;
GRANT SELECT, INSERT, UPDATE ON files, files_enriched, enrichments, findings, workflows, file_listings,
    file_linkings, chromium.history, chromium.downloads, chromium.state_keys, chromium.chrome_keys, chromium.logins,
    chromium.cookies, dpapi.masterkeys, dpapi.domain_backup_keys TO nemesis_enrichment;
GRANT SELECT, INSERT, UPDATE, DELETE ON transforms, yara_seed_rules TO nemesis_enrichment;
GRANT SELECT, INSERT, DELETE ON plaintext_content TO nemesis_enrichment;
GRANT SELECT, INSERT ON dpapi.system_credentials TO nemesis_enrichment;
GRANT SELECT, UPDATE ON yara_rules, yara_rulesets TO nemesis_enrichment;
GRANT SELECT ON projects, auth.tool_settings, auth.project_tools TO nemesis_enrichment;

-- document-conversion (nemesis_conversion): the transforms it makes and its workflows
GRANT SELECT ON files_enriched, projects TO nemesis_conversion;
-- (ON CONFLICT names columns: reading them is part of an insert that skips duplicates)
GRANT INSERT, SELECT (object_id, transform_object_id) ON transforms TO nemesis_conversion;
GRANT SELECT, INSERT, UPDATE ON workflows TO nemesis_conversion;

-- decompiler-service (nemesis_decompiler): its symbol stores, and the progress of the transforms it makes
GRANT SELECT, INSERT, UPDATE ON symbol_stores TO nemesis_decompiler;
GRANT SELECT ON files_enriched, enrichments, projects TO nemesis_decompiler;
GRANT SELECT, UPDATE ON transforms TO nemesis_decompiler;

-- housekeeping (nemesis_housekeeping): deletes the data of expired and expunged projects (each table of project
-- data, which it also vacuums: MAINTAIN) and their workflows' state, claims projects for expunging, and trims the
-- agents' and MCP actions' old rows and the chats past CHAT_RETENTION_DAYS. No DDL.
GRANT SELECT, UPDATE ON projects TO nemesis_housekeeping;
GRANT SELECT ON project_lifecycle, agent_definitions TO nemesis_housekeeping;
GRANT SELECT, INSERT, UPDATE ON project_expunge_runs TO nemesis_housekeeping;
GRANT SELECT, INSERT, UPDATE ON housekeeping_status TO nemesis_housekeeping;
GRANT SELECT, DELETE, MAINTAIN ON chat_messages, chat_sessions, agent_runs, agent_batches, findings, findings_triage_history, mcp_actions,
    yara_rules, enrichments, plaintext_content, files_feedback, files_view_history, workflows, container_processing,
    archive_worker_requests, chromium.history, chromium.downloads, chromium.logins, chromium.cookies, chromium.chrome_keys,
    chromium.state_keys, dpapi.masterkeys, dpapi.domain_backup_keys, dpapi.system_credentials, file_listings,
    file_linkings, transforms, files_enriched, files TO nemesis_housekeeping;
GRANT UPDATE ON mcp_actions TO nemesis_housekeeping;
-- (SELECT ... FOR UPDATE: a chat is locked while its turns' runs are deleted)
GRANT UPDATE ON chat_sessions TO nemesis_housekeeping;
GRANT SELECT, DELETE ON project_keys, agent_spend TO nemesis_housekeeping;

-- agents (nemesis_agents): the agent runtime (its dispatcher, run queue, input builders and control routes). It changes
-- Nemesis data only through web-api's MCP tools, as each run's principal: it writes the agents' own tables and the
-- chats, and nothing else but through the functions of the agents schema (THE AGENTS SERVICE, above).
--   - The agents' tables: everything. The chats: one user's at a time (their policy, below).
--   - What the dispatcher, the input builders, the access check before them, the triage consensus and the definitions'
--     checks read, across projects on purpose: the runner checks the run's principal before a builder reads anything
--     (agents/run_access.py), and the dispatcher queues runs only where that check would pass. Of mcp_actions, whether
--     a triage entry's action was an agent's (the consensus); of the workflows, whether a file's enrichment has
--     finished and when (the dispatcher's `file` trigger).
--   - The auth schema: what authenticating its callers takes (web-api's delegated tokens for it; it accepts no other
--     token), the project access of a run's principal, and minting a run's delegated token for web-api's MCP server
--     (INSERT and DELETE on auth.delegated_tokens). Minting means it can act as any user: it stays as trusted as
--     web-api. Of auth.users and auth.api_tokens, only the columns it reads (no password or token hash).
--   - Phoenix's and LiteLLM's databases: one function each (litellm-database.sql.in, phoenix-database.sql.in).
GRANT SELECT, INSERT, UPDATE, DELETE ON agent_definitions, agent_runs, agent_batches, agent_spend, agent_global_pause,
    agent_litellm_keys, chat_sessions, chat_messages TO nemesis_agents;
GRANT SELECT ON projects, files_enriched, findings, findings_triage_history, transforms TO nemesis_agents;
GRANT SELECT (id, agent_name) ON mcp_actions TO nemesis_agents;
GRANT SELECT (object_id, status, start_time, runtime_seconds) ON workflows TO nemesis_agents;
GRANT SELECT (id, username, kind, disabled, password_must_change) ON auth.users TO nemesis_agents;
GRANT SELECT ON auth.roles, auth.effective_system_grants, auth.user_permissions, auth.project_access,
    auth.tool_settings, auth.project_tools TO nemesis_agents;
GRANT SELECT (id, user_id, expires_at, revoked_at) ON auth.api_tokens TO nemesis_agents;
GRANT SELECT, INSERT, DELETE ON auth.delegated_tokens TO nemesis_agents;

-- Hasura (nemesis_hasura): the tables infra/hasura/metadata tracks, read; written only in the columns its insert
-- and update permissions name (its role `user` is the only one any client uses)
GRANT SELECT ON document_search_results, container_processing, workflows, enrichments, files, file_tags,
    files_enriched, files_feedback, files_view_history, findings, findings_triage_history, plaintext_content,
    transforms, yara_rules, symbol_stores, file_linkings, file_listings, chromium.history,
    chromium.downloads, chromium.logins, chromium.cookies, chromium.state_keys, chromium.chrome_keys,
    dpapi.masterkeys, dpapi.system_credentials, dpapi.domain_backup_keys, projects, auth.project_access,
    auth.user_permissions TO nemesis_hasura;
GRANT INSERT (tag_name) ON file_tags TO nemesis_hasura;
GRANT UPDATE (file_tags) ON files_enriched TO nemesis_hasura;
GRANT INSERT (comments, missing_file_viewer, missing_parser, object_id, sensitive_info_not_detected, automated,
    username), UPDATE (comments, missing_file_viewer, missing_parser, sensitive_info_not_detected, automated, username)
    ON files_feedback TO nemesis_hasura;
GRANT INSERT (object_id, automated, username) ON files_view_history TO nemesis_hasura;
GRANT INSERT (finding_id, value, automated, username) ON findings_triage_history TO nemesis_hasura;
GRANT INSERT (content, enabled, name, project_id, source), UPDATE (content, enabled, updated_at) ON yara_rules
    TO nemesis_hasura;
GRANT INSERT (auth_secret, auth_type, enabled, name, priority, url),
    UPDATE (auth_secret, auth_type, enabled, priority, url), DELETE ON symbol_stores TO nemesis_hasura;
GRANT DELETE ON file_linkings TO nemesis_hasura;

-- A sequence is used by whoever may insert into its table
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT DISTINCT g.grantee, seq.oid::regclass AS seq
        FROM information_schema.role_table_grants g
        JOIN pg_catalog.pg_class t ON t.oid = format('%I.%I', g.table_schema, g.table_name)::regclass
        JOIN pg_catalog.pg_depend d ON d.refobjid = t.oid AND d.classid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
        JOIN pg_catalog.pg_class seq ON seq.oid = d.objid AND seq.relkind = 'S'
        WHERE g.privilege_type = 'INSERT' AND g.grantee LIKE 'nemesis\_%'
    LOOP
        EXECUTE format('GRANT USAGE ON SEQUENCE %s TO %I', r.seq, r.grantee);
    END LOOP;
    -- Column-level INSERT (Hasura's) counts too
    FOR r IN
        SELECT DISTINCT g.grantee, seq.oid::regclass AS seq
        FROM information_schema.column_privileges g
        JOIN pg_catalog.pg_class t ON t.oid = format('%I.%I', g.table_schema, g.table_name)::regclass
        JOIN pg_catalog.pg_depend d ON d.refobjid = t.oid AND d.classid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
        JOIN pg_catalog.pg_class seq ON seq.oid = d.objid AND seq.relkind = 'S'
        WHERE g.privilege_type = 'INSERT' AND g.grantee LIKE 'nemesis\_%'
    LOOP
        EXECUTE format('GRANT USAGE ON SEQUENCE %s TO %I', r.seq, r.grantee);
    END LOOP;
END
$$;

-- Row-level security: the services see every row of the tables they are granted (one policy per table, naming
-- exactly those roles; nemesis_api keeps its own policies above). A role granted nothing on a table sees no row of it
-- even if it is ever given one by mistake: only the roles named here are in its policy.
DO $$
DECLARE
    t regclass;
    roles text;
BEGIN
    FOR t, roles IN SELECT * FROM (VALUES
        ('projects'::regclass, 'nemesis_web, nemesis_enrichment, nemesis_conversion, nemesis_decompiler, '
                               'nemesis_housekeeping, nemesis_agents, nemesis_hasura'),
        ('files'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('files_enriched'::regclass, 'nemesis_enrichment, nemesis_conversion, nemesis_decompiler, '
                                     'nemesis_housekeeping, nemesis_agents, nemesis_hasura'),
        ('container_processing'::regclass, 'nemesis_web, nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('archive_worker_requests'::regclass, 'nemesis_web, nemesis_enrichment, nemesis_housekeeping'),
        ('workflows'::regclass, 'nemesis_web, nemesis_enrichment, nemesis_conversion, nemesis_housekeeping, '
                                'nemesis_agents, nemesis_hasura'),
        ('file_listings'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('file_linkings'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('files_view_history'::regclass, 'nemesis_housekeeping, nemesis_hasura'),
        ('files_feedback'::regclass, 'nemesis_housekeeping, nemesis_hasura'),
        ('enrichments'::regclass, 'nemesis_enrichment, nemesis_decompiler, nemesis_housekeeping, nemesis_hasura'),
        ('transforms'::regclass, 'nemesis_enrichment, nemesis_conversion, nemesis_decompiler, nemesis_housekeeping, '
                                 'nemesis_agents, nemesis_hasura'),
        ('plaintext_content'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('findings'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_agents, nemesis_hasura'),
        ('findings_triage_history'::regclass, 'nemesis_housekeeping, nemesis_agents, nemesis_hasura'),
        ('yara_rules'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('chromium.history'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('chromium.downloads'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('chromium.logins'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('chromium.cookies'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('chromium.state_keys'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('chromium.chrome_keys'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('dpapi.masterkeys'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('dpapi.domain_backup_keys'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('dpapi.system_credentials'::regclass, 'nemesis_enrichment, nemesis_housekeeping, nemesis_hasura'),
        ('mcp_actions'::regclass, 'nemesis_web, nemesis_housekeeping, nemesis_agents'),
        ('agent_definitions'::regclass, 'nemesis_web, nemesis_housekeeping, nemesis_agents'),
        ('agent_runs'::regclass, 'nemesis_web, nemesis_housekeeping, nemesis_agents'),
        ('agent_batches'::regclass, 'nemesis_housekeeping, nemesis_agents'),
        ('agent_spend'::regclass, 'nemesis_housekeeping, nemesis_agents'),
        ('agent_global_pause'::regclass, 'nemesis_web, nemesis_agents'),
        ('agent_litellm_keys'::regclass, 'nemesis_agents'),
        -- The chats: housekeeping deletes them; the agents service has its own policy (chat_owner, below)
        ('chat_sessions'::regclass, 'nemesis_housekeeping'),
        ('chat_messages'::regclass, 'nemesis_housekeeping')
    ) AS rules
    LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS service_access ON %s', t);
        EXECUTE format('CREATE POLICY service_access ON %s FOR ALL TO %s USING (true) WITH CHECK (true)', t, roles);
    END LOOP;
END
$$;

-- The functions that run as their owner (SECURITY DEFINER) are called by the roles named here only. Trigger functions
-- are left out: a trigger runs its function whoever fired it, and nobody can call one directly.
-- (archive_worker_demand() is called by no service: on Kubernetes KEDA's own login, nemesis_keda, is granted it)
REVOKE ALL ON FUNCTION seed_yara_rules(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION seed_yara_rules(uuid) TO nemesis_enrichment;
GRANT EXECUTE ON FUNCTION auth.current_projects(text) TO nemesis_web, nemesis_agents;

-- The chats (CHAT, above): the agents service sees and writes one user's at a time. Every chat query of the service
-- runs in a transaction that names the user it acts for (SET LOCAL nemesis.chat_user_id, agents/chat.py); a
-- transaction that names none sees and writes no chat. A turn's messages are visible with their chat.
-- libs/common/tests/test_database_roles_postgres.py (CHAT_POLICIES) holds these two.
DROP POLICY IF EXISTS chat_owner ON chat_sessions;
CREATE POLICY chat_owner ON chat_sessions FOR ALL TO nemesis_agents
    USING (user_id = NULLIF(current_setting('nemesis.chat_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('nemesis.chat_user_id', true), '')::uuid);
DROP POLICY IF EXISTS chat_owner ON chat_messages;
CREATE POLICY chat_owner ON chat_messages FOR ALL TO nemesis_agents
    USING (EXISTS (SELECT 1 FROM chat_sessions s WHERE s.id = chat_messages.session_id))
    WITH CHECK (EXISTS (SELECT 1 FROM chat_sessions s WHERE s.id = chat_messages.session_id));
