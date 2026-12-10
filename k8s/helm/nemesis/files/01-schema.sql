CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;

-----------------------
-- PROJECTS
-----------------------
-- An engagement. Every file, and everything derived from it, belongs to one project, and a user only sees the
-- projects they are a member of (or all of them, with the projects:AccessAll permission): see AUTHENTICATION AND
-- AUTHORIZATION at the end of this file. A project is created before data is submitted to it, and its name never
-- changes.
CREATE TABLE IF NOT EXISTS projects (
    name VARCHAR(255) PRIMARY KEY CHECK (btrim(name) <> '' AND name = btrim(name)),
    description TEXT NOT NULL DEFAULT '',
    archived BOOLEAN NOT NULL DEFAULT FALSE,  -- kept and readable, but takes no new data
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- 'Alpha' and 'alpha' would be told apart everywhere but by the people using them
CREATE UNIQUE INDEX IF NOT EXISTS idx_projects_name_lower ON projects (lower(name));
-- A new deployment starts with one project to work in (only when the database is created: a deleted one stays gone)
INSERT INTO projects (name, description) VALUES ('default', 'Created with Nemesis') ON CONFLICT DO NOTHING;


-----------------------
-- FILES
-----------------------
CREATE TABLE IF NOT EXISTS files (
    object_id UUID PRIMARY KEY,
    agent_id VARCHAR(255) NOT NULL,
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    expiration TIMESTAMP WITH TIME ZONE NOT NULL,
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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    expiration TIMESTAMP WITH TIME ZONE NOT NULL,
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
    -- Number of findings for this file, kept current by the findings_count triggers on findings
    findings_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS enrichments (
    enrichment_id BIGSERIAL PRIMARY KEY,
    object_id UUID NOT NULL,
    module_name VARCHAR(255) NOT NULL,
    result_data JSONB NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS transforms (
    transform_id BIGSERIAL PRIMARY KEY,
    object_id UUID NOT NULL,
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
    username VARCHAR(255) NOT NULL,
    automated BOOLEAN,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS files_feedback (
    object_id UUID PRIMARY KEY,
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
-- Only web-api's MCP server (web_api/mcp/actions.py) reads and writes it, as the owner, with the caller and project
-- filters in its own queries: no other role is granted anything on it (see the end of this file), and it is not
-- tracked in Hasura.
-- A record, so no foreign keys: it outlives the user, project, file or finding it names (like the usernames in
-- findings_triage_history). A triage entry an action wrote points back at it (findings_triage_history.action_id).
-- The one exception is agent_run_id, which points at the agent run that asked (agent_runs, below) and is cleared when
-- that run is deleted. Housekeeping strips a decided action's content DEFAULT_EXPIRATION_DAYS after the decision
-- (arguments, summary, note, result, error, downstream_ref) and keeps the rest as the audit trail: content_expired_at
-- says when.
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
    token_projects TEXT[],  -- the credential's project limit (NULL: none), applied again when an approved action runs
    client_label VARCHAR(64),  -- X-Nemesis-Client: the client's own label, for the record only
    agent_name VARCHAR(255),  -- set for an agent run (not yet: no agent calls the MCP server)
    agent_run_id UUID,  -- references agent_runs(id) ON DELETE SET NULL (added below, after that table)
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),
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
    -- Copy of files_enriched.path (findings_set_file_path / files_enriched_propagate_path triggers) so
    -- the Findings list can sort and search by path without joining files_enriched
    file_path TEXT
);

CREATE TABLE IF NOT EXISTS findings_triage_history (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL,
    username VARCHAR(255) NOT NULL,
    automated BOOLEAN,
    value VARCHAR(255) NOT NULL CHECK (value IN ('true_positive', 'false_positive', 'needs_review', 'not_triaged', 'error')),
    explanation VARCHAR(5000),
    confidence REAL,
    true_positive_context VARCHAR(5000),
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    -- The MCP action that wrote this entry (NULL: written in the web interface, through the API or by a built-in
    -- agent). Kept as long as the entry is: an action an entry points at can't be deleted
    action_id BIGINT REFERENCES mcp_actions(id)
);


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
CREATE INDEX IF NOT EXISTS idx_files_enriched_findings_count ON files_enriched(findings_count, object_id);

-- Keep findings.triage_id/triage_value/triage_automated pointing at the newest triage entry, whoever
-- writes it (UI, agents service, API)
CREATE OR REPLACE FUNCTION set_finding_latest_triage() RETURNS TRIGGER AS $$
BEGIN
    UPDATE findings
    SET triage_id = NEW.id, triage_value = NEW.value, triage_automated = COALESCE(NEW.automated, FALSE)
    WHERE finding_id = NEW.finding_id AND (triage_id IS NULL OR triage_id < NEW.id);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER findings_triage_history_set_latest
    AFTER INSERT ON findings_triage_history
    FOR EACH ROW EXECUTE FUNCTION set_finding_latest_triage();

-- Keep findings.file_path equal to the file's path
CREATE OR REPLACE FUNCTION set_finding_file_path() RETURNS TRIGGER AS $$
BEGIN
    SELECT path INTO NEW.file_path FROM files_enriched WHERE object_id = NEW.object_id;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER findings_set_file_path
    BEFORE INSERT OR UPDATE OF object_id ON findings
    FOR EACH ROW EXECUTE FUNCTION set_finding_file_path();

CREATE OR REPLACE FUNCTION propagate_file_path_to_findings() RETURNS TRIGGER AS $$
BEGIN
    UPDATE findings SET file_path = NEW.path WHERE object_id = NEW.object_id;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER files_enriched_propagate_path
    AFTER UPDATE OF path ON files_enriched
    FOR EACH ROW WHEN (OLD.path IS DISTINCT FROM NEW.path)
    EXECUTE FUNCTION propagate_file_path_to_findings();

-- Keep files_enriched.findings_count in step with the findings rows for each file
CREATE OR REPLACE FUNCTION update_file_findings_count() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        UPDATE files_enriched SET findings_count = findings_count + 1 WHERE object_id = NEW.object_id;
    END IF;
    IF TG_OP IN ('DELETE', 'UPDATE') THEN
        UPDATE files_enriched SET findings_count = findings_count - 1 WHERE object_id = OLD.object_id;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER findings_count_insert_delete
    AFTER INSERT OR DELETE ON findings
    FOR EACH ROW EXECUTE FUNCTION update_file_findings_count();

CREATE OR REPLACE TRIGGER findings_count_object_id_update
    AFTER UPDATE OF object_id ON findings
    FOR EACH ROW WHEN (OLD.object_id IS DISTINCT FROM NEW.object_id)
    EXECUTE FUNCTION update_file_findings_count();


-----------------------
-- AGENTS
-----------------------
-- The agents runtime (projects/agents): agents defined as data, and a record of every run, which is also the queue
-- the runtime's workers claim from. Only the runtime reads and writes these tables, as the owner; housekeeping deletes
-- old rows. No other role is granted anything on them (see the end of this file) and Hasura does not track them: they
-- hold model input and output of every project.

-- One agent. Built-in rows are seeded from the runtime's own definitions; on start, a built-in row nobody has edited
-- (updated_by NULL) takes the current seed, and an edited one is kept.
CREATE TABLE IF NOT EXISTS agent_definitions (
    name VARCHAR(64) PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9_-]*$'),  -- a slug: agent_runs.agent_name, agent:<name>
    display_name VARCHAR(255) NOT NULL CHECK (btrim(display_name) <> ''),
    description TEXT NOT NULL DEFAULT '',
    -- Username of the auth.users service account (kind 'service') that triggered runs act as. A username, not a
    -- foreign key: the runtime refuses to start runs for an account that is missing, disabled or has no role
    service_account VARCHAR(255),
    run_permission VARCHAR(64) NOT NULL DEFAULT 'agents:Run',  -- what a person needs to start a run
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
    token_projects TEXT[],
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),
    selection JSONB NOT NULL,  -- the filter or the explicit ids it was created from
    total INTEGER NOT NULL DEFAULT 0 CHECK (total >= 0),  -- runs created
    status VARCHAR(16) NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'cancelled', 'stopped')),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- One run of an agent, and the queue: a worker claims queued rows (FOR UPDATE SKIP LOCKED), owns a running one through
-- its lease (locked_by, locked_until), and spends an attempt before any model call.
-- Like mcp_actions, it names its agent, principal and project without foreign keys (the run keeps its snapshot when
-- its definition is deleted, and the runtime fails a run whose principal no longer resolves). It goes with the file
-- or finding it is about; a run about neither is deleted by housekeeping DEFAULT_EXPIRATION_DAYS after it finished.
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
    -- 'trigger', or the username of whoever started it. The run acts as principal_user_id, within token_projects
    -- (the project limit of the credential the starter used; NULL: none)
    started_by VARCHAR(255) NOT NULL CHECK (btrim(started_by) <> ''),
    principal_user_id UUID NOT NULL,
    token_projects TEXT[],
    project VARCHAR(255) CHECK (btrim(project) <> ''),  -- the project it works in; NULL only for text and report input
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
    tool_calls JSONB NOT NULL DEFAULT '[]',  -- in order: tool, masked arguments, ids touched, result size, action_id
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP WITH TIME ZONE,
    finished_at TIMESTAMP WITH TIME ZONE,
    CHECK (attempt <= max_attempts),
    -- a run about a file or finding works in that project
    CHECK (project IS NOT NULL OR (object_id IS NULL AND finding_id IS NULL))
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
    ef.project,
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
CREATE TABLE IF NOT EXISTS yara_rules (
    name VARCHAR(255) NOT NULL PRIMARY KEY,
    content TEXT NOT NULL,
    source VARCHAR(255),
    enabled BOOLEAN NOT NULL DEFAULT true,
    alert_enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);


-----------------------
-- Agent Prompts
-----------------------
CREATE TABLE IF NOT EXISTS agent_prompts (
    name VARCHAR(255) NOT NULL PRIMARY KEY,
    description TEXT,
    prompt TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);


-----------------------
-- Alert Settings
-----------------------
CREATE TABLE IF NOT EXISTS alert_settings (
    id INTEGER PRIMARY KEY DEFAULT 1,
    alerting_enabled BOOLEAN NOT NULL DEFAULT true,
    minimum_severity INTEGER NOT NULL DEFAULT 4 CHECK (minimum_severity >= 0 AND minimum_severity <= 10),
    category_excluded TEXT[] DEFAULT '{}',
    category_included TEXT[] DEFAULT '{}',
    file_path_excluded_regex TEXT[] DEFAULT '{}',
    file_path_included_regex TEXT[] DEFAULT '{}',
    llm_triage_values_to_alert TEXT[] DEFAULT '{"true_positive"}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT single_row_check CHECK (id = 1)
);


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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
    -- Only known sources: unknown-origin files are never grouped as one host
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> '' AND source <> 'unknown://unknown'),
    file_path_1 TEXT NOT NULL,
    file_path_2 TEXT NOT NULL,
    link_type VARCHAR(255),  -- Optional: to specify the type of relationship
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(project, source, file_path_1, file_path_2)
);

-- Create indexes for efficient lookups in both directions
CREATE INDEX IF NOT EXISTS idx_file_linkings_file_1 ON file_linkings(file_path_1);
CREATE INDEX IF NOT EXISTS idx_file_linkings_file_2 ON file_linkings(file_path_2);
CREATE INDEX IF NOT EXISTS idx_file_linkings_source ON file_linkings(project, source);


-----------------------
-- FILE LISTINGS
-----------------------
CREATE TABLE IF NOT EXISTS file_listings (
    listing_id BIGSERIAL PRIMARY KEY,
    -- Kept per project: the same source (host) in two projects has two separate sets of rows
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
    -- Only known sources: unknown-origin files are never grouped as one host
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> '' AND source <> 'unknown://unknown'),
    path TEXT NOT NULL,
    object_id UUID,
    status VARCHAR(50) NOT NULL CHECK (status IN ('needs_to_be_collected', 'not_exists', 'collected', 'not_wanted')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    path_lower TEXT GENERATED ALWAYS AS (LOWER(path)) STORED,
    UNIQUE(project, source, path_lower),
    FOREIGN KEY (object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE
);

-- Create indexes for efficient queries
CREATE INDEX IF NOT EXISTS idx_file_listings_source ON file_listings(project, source);
CREATE INDEX IF NOT EXISTS idx_file_listings_status ON file_listings(status);
CREATE INDEX IF NOT EXISTS idx_file_listings_object_id ON file_listings(object_id);
-- Create composite index for efficient path prefix queries
CREATE INDEX IF NOT EXISTS idx_file_listings_source_path ON file_listings(project, source, path);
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
        project,
        source,
        get_path_parent(path) as folder_path,
        get_path_depth(get_path_parent(path)) as depth
    FROM file_listings
    WHERE get_path_parent(path) != ''

    UNION

    -- Add parent folders recursively
    SELECT
        project,
        source,
        get_path_parent(folder_path) as folder_path,
        get_path_depth(get_path_parent(folder_path)) as depth
    FROM folder_paths
    WHERE get_path_parent(folder_path) != '' AND get_path_parent(folder_path) != folder_path
)
SELECT
    project,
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
    project,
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

CREATE OR REPLACE TRIGGER update_yara_rules_updated_at
    BEFORE UPDATE ON yara_rules
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_agent_prompts_updated_at
    BEFORE UPDATE ON agent_prompts
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_agent_definitions_updated_at
    BEFORE UPDATE ON agent_definitions
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE OR REPLACE TRIGGER update_alert_settings_updated_at
    BEFORE UPDATE ON alert_settings
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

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
    filename VARCHAR(255),
    enrichments_success TEXT[] DEFAULT '{}',
    enrichments_failure TEXT[] DEFAULT '{}',
    status TEXT NOT NULL CHECK (status IN ('SCHEDULED', 'RUNNING', 'COMPLETED', 'FAILED', 'TIMEOUT')),
    runtime_seconds REAL,
    start_time TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    is_purged BOOLEAN NOT NULL DEFAULT false
);

-- Used by subscription handlers (noseyparker, dotnet) for workflow updates by object_id
-- Partial index: only indexes active workflows to reduce size and write overhead
CREATE INDEX IF NOT EXISTS idx_workflows_object_id_active ON workflows(object_id) WHERE status IN ('SCHEDULED', 'RUNNING');

-- Index for workflow purger queries (workflow_purger.py)
-- Optimizes queries that find non-scheduled workflows needing purge verification
-- Partial index: only indexes non-scheduled workflows to minimize size and write overhead
CREATE INDEX IF NOT EXISTS idx_workflows_purge_candidates ON workflows(status, is_purged, start_time) WHERE status != 'SCHEDULED';


-----------------------
-- DAPR State Store
-----------------------
-- Dapr state store table for workflow state management
-- This table experiences high churn with frequent inserts and deletes
CREATE TABLE IF NOT EXISTS dapr_state (
    key TEXT PRIMARY KEY,
    value BYTEA NOT NULL,
    etag UUID NOT NULL DEFAULT gen_random_uuid(),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    updated_at TIMESTAMP WITH TIME ZONE,
    expires_at TIMESTAMP WITH TIME ZONE
);

-- Index for expiration-based queries
CREATE INDEX IF NOT EXISTS dapr_state_expires_at_idx ON dapr_state(expires_at);

-- Dapr metadata table
CREATE TABLE IF NOT EXISTS dapr_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Configure aggressive autovacuum for dapr_state due to high insert/delete churn
-- This prevents table bloat during bursty workloads
ALTER TABLE dapr_state SET (
    autovacuum_vacuum_scale_factor = 0.02,      -- Vacuum when 2% of rows change (default: 20%)
    autovacuum_vacuum_cost_delay = 2,            -- Aggressive vacuuming with minimal delay
    autovacuum_vacuum_cost_limit = 2000,         -- Allow more vacuum work per round (default: 200)
    autovacuum_analyze_scale_factor = 0.05       -- Update statistics when 5% of rows change
);


-----------------------
-- Container Processing Tracking
-----------------------
CREATE TABLE IF NOT EXISTS container_processing (
    container_id UUID NOT NULL PRIMARY KEY DEFAULT gen_random_uuid(),
    container_type VARCHAR(50) NOT NULL CHECK (container_type IN ('zip', 'dd_image')),
    original_filename VARCHAR(255),
    original_size BIGINT,
    agent_id VARCHAR(255) NOT NULL,
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
    status VARCHAR(50) NOT NULL DEFAULT 'submitted' CHECK (status IN (
        'submitted', 'processing', 'extracting', 'extracted', 'workflows_complete', 'failed'
    )),
    total_files_extracted INTEGER NOT NULL DEFAULT 0,
    total_bytes_extracted BIGINT NOT NULL DEFAULT 0,
    submitted_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    expiration TIMESTAMP WITH TIME ZONE,
    processing_started_at TIMESTAMP WITH TIME ZONE,
    processing_completed_at TIMESTAMP WITH TIME ZONE,
    error_message TEXT,
    workflows_completed INTEGER NOT NULL DEFAULT 0,
    workflows_failed INTEGER NOT NULL DEFAULT 0,
    workflows_total INTEGER NOT NULL DEFAULT 0,
    total_bytes_processed BIGINT NOT NULL DEFAULT 0
);


-- Create phoenix database
CREATE DATABASE phoenix;

-- Create litellm database
CREATE DATABASE litellm;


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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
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
CREATE UNIQUE INDEX IF NOT EXISTS chromium_history_source_key ON chromium.history (project, source, username, browser, url, title, last_visit_time)
    NULLS NOT DISTINCT WHERE source <> 'unknown://unknown';

-- "downloads" table in "History" file
CREATE TABLE IF NOT EXISTS chromium.downloads (
    id SERIAL PRIMARY KEY,
    originating_object_id UUID,
    agent_id VARCHAR(255),
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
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
CREATE UNIQUE INDEX IF NOT EXISTS chromium_downloads_source_key ON chromium.downloads (project, source, username, browser, url, download_path, start_time)
    NULLS NOT DISTINCT WHERE source <> 'unknown://unknown';

-- extracted from a Chromium "Local State" file
CREATE TABLE chromium.state_keys (
    id SERIAL PRIMARY KEY,
    originating_object_id UUID,
    agent_id VARCHAR(255),
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
    username TEXT,                                      -- username extracted from user data directory, if applicable
    browser TEXT,                                       -- browser name extracted from user data directory, if applicable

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
CREATE UNIQUE INDEX IF NOT EXISTS chromium_state_keys_source_key ON chromium.state_keys (project, source, username, browser)
    WHERE source <> 'unknown://unknown';

-- AES keys extracted from a CNG "Google Chromekey1" CNG file from C:\ProgramData\Microsoft\Crypto\SystemKeys\
--      Used in v3 of the Chromium ABE decryption
CREATE TABLE chromium.chrome_keys (
    id SERIAL PRIMARY KEY,
    originating_object_id UUID,
    agent_id VARCHAR(255),
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),                               -- should only be one key per host/source
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),

    key_masterkey_guid UUID,                            -- associated _system_ masterkey GUID for key_bytes_enc
    key_bytes_enc BYTEA,                                -- the raw DPAPI blob bytes from the CNG file
    key_bytes_dec BYTEA,                                -- completely dec AES key value
    key_is_decrypted BOOLEAN,

    FOREIGN KEY (originating_object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE,
    -- Keyed by host too: the same SYSTEM masterkey GUID from another source must not replace this host's key
    UNIQUE (project, source, key_masterkey_guid)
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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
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
CREATE UNIQUE INDEX IF NOT EXISTS chromium_logins_source_key ON chromium.logins (project, source, username, browser, origin_url, username_value)
    NULLS NOT DISTINCT WHERE source <> 'unknown://unknown';

-- "cookies" table in "Cookies" file
CREATE TABLE IF NOT EXISTS chromium.cookies (
    id SERIAL PRIMARY KEY,
    originating_object_id UUID,
    agent_id VARCHAR(255),
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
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
CREATE UNIQUE INDEX IF NOT EXISTS chromium_cookies_source_key ON chromium.cookies (project, source, username, browser, host_key, name, path)
    NULLS NOT DISTINCT WHERE source <> 'unknown://unknown';

-- DPAPI tables
CREATE SCHEMA dpapi;

-- Every DPAPI table is scoped to a project: key material from one engagement never decrypts data in another.
CREATE TABLE IF NOT EXISTS dpapi.masterkeys (
    id SERIAL PRIMARY KEY,
    project TEXT NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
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
    UNIQUE (project, guid),
    CHECK (NOT plaintext_verified OR (plaintext_key IS NOT NULL AND plaintext_source IN ('credential', 'dpapi_system')))
);

CREATE TABLE IF NOT EXISTS dpapi.domain_backup_keys (
    id SERIAL PRIMARY KEY,
    project TEXT NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
    guid TEXT NOT NULL,
    key_data BYTEA NOT NULL,
    domain_controller TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project, guid)
);

CREATE TABLE IF NOT EXISTS dpapi.system_credentials (
    id SERIAL PRIMARY KEY,
    project TEXT NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name),
    user_key BYTEA NOT NULL,
    machine_key BYTEA NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project, user_key, machine_key)
);

-- The (project, ...) unique constraints index project-first lookups; these cover the remaining filters.
CREATE INDEX IF NOT EXISTS idx_dpapi_masterkeys_project_backup_key ON dpapi.masterkeys(project, backup_key_guid);
CREATE INDEX IF NOT EXISTS idx_dpapi_masterkeys_project_type ON dpapi.masterkeys(project, masterkey_type);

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
-- CHATBOT READ-ONLY USER
-----------------------
-- Create read-only user for chatbot queries with restricted table access. It has no password here (so it can't
-- log in): 03-chatbot-password.sh sets one from CHATBOT_DB_PASSWORD.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'chatbot_readonly') THEN
        CREATE USER chatbot_readonly;
    END IF;
END
$$;

-- Grant connection and schema usage
GRANT CONNECT ON DATABASE enrichment TO chatbot_readonly;
GRANT USAGE ON SCHEMA public TO chatbot_readonly;
GRANT USAGE ON SCHEMA chromium TO chatbot_readonly;

-- Grant SELECT on specific tables only (chatbot-accessible tables)
GRANT SELECT ON files_enriched TO chatbot_readonly;
GRANT SELECT ON enrichments TO chatbot_readonly;
GRANT SELECT ON findings TO chatbot_readonly;
GRANT SELECT ON file_linkings TO chatbot_readonly;
GRANT SELECT ON findings_triage_history TO chatbot_readonly;
GRANT SELECT ON plaintext_content TO chatbot_readonly;
GRANT SELECT ON chromium.cookies TO chatbot_readonly;
GRANT SELECT ON chromium.logins TO chatbot_readonly;

-- Explicitly revoke write permissions to ensure read-only access
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM chatbot_readonly;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA chromium FROM chatbot_readonly;
REVOKE CREATE ON SCHEMA public FROM chatbot_readonly;
REVOKE CREATE ON SCHEMA chromium FROM chatbot_readonly;

-----------------------
-- UI SCALE: dashboard, reporting, file browser, containers
-----------------------
-- Dashboard "files over time" chart: per-interval counts of submitted files (index-only range counts
-- instead of one full files_enriched scan per interval).
CREATE INDEX IF NOT EXISTS idx_files_enriched_created_at_submitted
    ON files_enriched (created_at) WHERE originating_object_id IS NULL;

-- Source reports (web_api reporting_routes) filter files with UPPER(source) = <source>.
CREATE INDEX IF NOT EXISTS idx_files_enriched_upper_source ON files_enriched (UPPER(source));

-- File browser: parent folder of a file_listings path in the UI's form (leading slashes stripped,
-- '/'-separated, '' for the root), e.g. '/a/b/c.txt' -> 'a/b', 'c.txt' -> ''.
CREATE OR REPLACE FUNCTION file_listing_parent(file_path text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $$ SELECT regexp_replace(ltrim(file_path, '/'), '/?[^/]*$', '') $$;

-- One folder level of a project's source at a time (web_api file_browser_routes): files of a folder are an index range
-- (keyset-paged by path) and sub-folders are found with a loose index scan over the parent column,
-- which needs byte ("C") ordering.
CREATE INDEX IF NOT EXISTS idx_file_listings_browse
    ON file_listings (project, source, (file_listing_parent(path)) COLLATE "C", path);

-- Containers page: newest first.
CREATE INDEX IF NOT EXISTS idx_container_processing_submitted_at ON container_processing (submitted_at DESC);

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
-- Users, roles, projects and the tokens that authenticate requests. web-api owns these tables; the permission
-- names and the built-in roles are defined in libs/common/common/auth/permissions.py and written at startup.
CREATE SCHEMA IF NOT EXISTS auth;

-- A role is a named set of permissions. Built-in roles are rewritten at every web-api start.
CREATE TABLE IF NOT EXISTS auth.roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(64) NOT NULL UNIQUE CHECK (btrim(name) <> ''),
    description TEXT NOT NULL DEFAULT '',
    builtin BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS auth.role_permissions (
    role_id UUID NOT NULL REFERENCES auth.roles(id) ON DELETE CASCADE,
    permission VARCHAR(64) NOT NULL,
    PRIMARY KEY (role_id, permission)
);

-- A person (kind 'user') or a non-human account that only uses API tokens (kind 'service').
-- A user signs in with a password (password_hash), through the identity provider (oidc_issuer + oidc_subject), or
-- both. A user without a role has no permissions.
CREATE TABLE IF NOT EXISTS auth.users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(255) NOT NULL CHECK (btrim(username) <> ''),
    kind VARCHAR(16) NOT NULL DEFAULT 'user' CHECK (kind IN ('user', 'service')),
    display_name VARCHAR(255) NOT NULL DEFAULT '',
    email VARCHAR(320),
    password_hash TEXT,
    oidc_issuer TEXT,
    oidc_subject TEXT,
    role_id UUID REFERENCES auth.roles(id) ON DELETE RESTRICT,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMP WITH TIME ZONE,
    last_login_at TIMESTAMP WITH TIME ZONE,
    -- The project the web interface last worked in, so every browser and sign-in starts there (deleting the
    -- project clears it; web-api ignores it once the user can no longer reach the project)
    active_project VARCHAR(255) REFERENCES projects(name) ON DELETE SET NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL)),
    CHECK (kind = 'user' OR (password_hash IS NULL AND oidc_issuer IS NULL)),
    UNIQUE (oidc_issuer, oidc_subject)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_users_username ON auth.users (lower(username));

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
CREATE INDEX IF NOT EXISTS idx_auth_users_role ON auth.users (role_id);

-- The account that automated finding triage is recorded under (findings_triage_history.username; the agents
-- service, TRIAGE_AGENT_USERNAME), and that the built-in agents' triggered runs act as. It has no password and no
-- tokens, so nothing can sign in as it, and it exists so that no person can be given its name. web-api gives it the
-- built-in Agent role once, in the start that creates that role (auth/service.py sync_builtin_roles); after that its
-- role is an administrator's to change.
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

-- projects: NULL means every project its owner can access; otherwise only the ones listed (and only while the
-- owner can access them).
CREATE TABLE IF NOT EXISTS auth.api_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_sha256 CHAR(64) NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL CHECK (btrim(name) <> ''),
    projects TEXT[],
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE,
    revoked_at TIMESTAMP WITH TIME ZONE,
    last_used_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_auth_api_tokens_user ON auth.api_tokens (user_id);

-- A token one service mints to act for a user at another (web-api, for a user's request that the agents service
-- carries out). Lives for a minute or two, and only the service named in `audience` accepts it. `projects` carries
-- over the limit of the credential the user presented.
CREATE TABLE IF NOT EXISTS auth.delegated_tokens (
    token_sha256 CHAR(64) PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    audience VARCHAR(64) NOT NULL CHECK (btrim(audience) <> ''),
    projects TEXT[],
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_delegated_tokens_expires ON auth.delegated_tokens (expires_at);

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

CREATE TABLE IF NOT EXISTS auth.project_members (
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> '') REFERENCES projects(name) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    added_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (project, user_id)
);
CREATE INDEX IF NOT EXISTS idx_auth_project_members_user ON auth.project_members (user_id);

-- Row filters compare a table's project with the caller's projects
CREATE INDEX IF NOT EXISTS idx_files_project ON files (project);
CREATE INDEX IF NOT EXISTS idx_files_enriched_project ON files_enriched (project);

-----------------------
-- WHO CAN ACCESS WHAT: THE ONE DEFINITION
-----------------------
-- These two views are the only place the access rules are written. Everything that limits what a user sees reads
-- them: the row-level security policies below (web-api's queries) and the Hasura permissions
-- (infra/hasura/metadata/tables.yaml). A disabled user has no rows in either, so they lose access everywhere at
-- once.

-- The permissions a user holds through their role
CREATE OR REPLACE VIEW auth.user_permissions AS
    SELECT u.id AS user_id, rp.permission
    FROM auth.users u
    JOIN auth.role_permissions rp ON rp.role_id = u.role_id
    WHERE NOT u.disabled;

-- The projects a user can access: the ones they are a member of, or every project with projects:AccessAll
CREATE OR REPLACE VIEW auth.project_access AS
    SELECT m.user_id, m.project
    FROM auth.project_members m
    JOIN auth.users u ON u.id = m.user_id
    WHERE NOT u.disabled
    UNION
    SELECT up.user_id, p.name
    FROM auth.user_permissions up
    CROSS JOIN projects p
    WHERE up.permission = 'projects:AccessAll';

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
    project_name text DEFAULT NULL,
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
        SELECT m.object_id, m.chunk_number, ef.file_name, ef.path, ef.extension, ef.project, ef.agent_id, ef.source,
               ef."timestamp"::timestamp with time zone AS "timestamp"
        FROM matches m
        JOIN files_enriched ef ON ef.object_id = m.object_id
        WHERE
            (path_pattern IS NULL OR ef.path LIKE path_pattern)
            AND (agent_pattern IS NULL OR ef.agent_id LIKE agent_pattern)
            AND (project_name IS NULL OR ef.project = project_name)
            AND (start_date IS NULL OR ef."timestamp" >= start_date)
            AND (end_date IS NULL OR ef."timestamp" <= end_date)
            AND (source_pattern IS NULL OR ef.source LIKE source_pattern)
            -- A user's search covers their projects only, before the limit: otherwise the newest matches of
            -- other projects would use up max_results and be dropped afterwards by Hasura's row filter
            AND (
                hasura_session IS NULL
                OR hasura_session ->> 'x-hasura-role' = 'admin'
                OR (
                    ef.project IN (
                        SELECT pa.project FROM auth.project_access pa
                        WHERE pa.user_id = (hasura_session ->> 'x-hasura-user-id')::uuid
                    )
                    -- and the projects this request may see (the active project, when one is chosen)
                    AND ef.project = ANY ((hasura_session ->> 'x-hasura-projects')::text[])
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
        t.project,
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
--   nemesis.token_projects  a JSON array of project names when the caller's API token is limited to some projects
-- Without nemesis.user_id (not set, or the transaction that set it has ended) no row is visible: a query that
-- forgets to say who is asking gets nothing, not everything.
--
-- The services of the processing pipeline connect as the database owner, which these policies don't apply to.
-- The role has no password here (so it can't log in): 04-api-password.sh sets one from NEMESIS_API_DB_PASSWORD.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'nemesis_api') THEN
        CREATE USER nemesis_api;
    END IF;
END
$$;

-- The caller's projects, as an array. SECURITY DEFINER: nemesis_api can't read the auth schema itself.
CREATE OR REPLACE FUNCTION auth.current_projects() RETURNS text[]
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    -- An unset setting reads as NULL or '' (after a transaction that set it): both mean "not given"
    SELECT COALESCE(array_agg(pa.project::text), '{}')
    FROM auth.project_access pa,
         (SELECT NULLIF(current_setting('nemesis.user_id', true), '')::uuid AS user_id,
                 NULLIF(current_setting('nemesis.token_projects', true), '')::jsonb AS token_projects) caller
    WHERE pa.user_id = caller.user_id
      AND (caller.token_projects IS NULL OR caller.token_projects ? pa.project::text)
$$;
REVOKE ALL ON FUNCTION auth.current_projects() FROM PUBLIC;
GRANT USAGE ON SCHEMA auth TO nemesis_api;
GRANT EXECUTE ON FUNCTION auth.current_projects() TO nemesis_api;

GRANT CONNECT ON DATABASE enrichment TO nemesis_api;
GRANT USAGE ON SCHEMA public, chromium, dpapi TO nemesis_api;

-- Tables with a project column: a row is visible, and can be written, when its project is one of the caller's.
-- (SELECT auth.current_projects()) is evaluated once per query, not per row.
DO $$
DECLARE
    t regclass;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'files', 'files_enriched', 'container_processing',
        'chromium.history', 'chromium.downloads', 'chromium.state_keys', 'chromium.chrome_keys',
        'chromium.logins', 'chromium.cookies',
        'dpapi.masterkeys', 'dpapi.domain_backup_keys', 'dpapi.system_credentials'
    ]::regclass[]
    LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS project_access ON %s', t);
        EXECUTE format(
            'CREATE POLICY project_access ON %s FOR ALL TO nemesis_api '
            'USING (project = ANY ((SELECT auth.current_projects())::text[])) '
            'WITH CHECK (project = ANY ((SELECT auth.current_projects())::text[]))', t);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO nemesis_api', t);
    END LOOP;
END
$$;

-- Tables that describe a file: visible when the file is (the lookup in files_enriched is itself filtered by the
-- policy above, so the rule isn't repeated here).
DO $$
DECLARE
    t regclass;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'enrichments', 'transforms', 'findings', 'files_feedback', 'files_view_history', 'plaintext_content'
    ]::regclass[]
    LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS project_access ON %s', t);
        EXECUTE format(
            'CREATE POLICY project_access ON %1$s FOR ALL TO nemesis_api '
            'USING (EXISTS (SELECT 1 FROM files_enriched fe WHERE fe.object_id = %1$s.object_id)) '
            'WITH CHECK (EXISTS (SELECT 1 FROM files_enriched fe WHERE fe.object_id = %1$s.object_id))', t);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO nemesis_api', t);
    END LOOP;
END
$$;

-- A triage entry is visible when its finding is
ALTER TABLE findings_triage_history ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS project_access ON findings_triage_history;
CREATE POLICY project_access ON findings_triage_history FOR ALL TO nemesis_api
    USING (EXISTS (SELECT 1 FROM findings f WHERE f.finding_id = findings_triage_history.finding_id))
    WITH CHECK (EXISTS (SELECT 1 FROM findings f WHERE f.finding_id = findings_triage_history.finding_id));
GRANT SELECT, INSERT, UPDATE, DELETE ON findings_triage_history TO nemesis_api;

-- File listings and linkings are written by the pipeline; the API only reads them.
ALTER TABLE file_listings ENABLE ROW LEVEL SECURITY;
ALTER TABLE file_linkings ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS project_access ON file_listings;
DROP POLICY IF EXISTS project_access ON file_linkings;
CREATE POLICY project_access ON file_listings FOR SELECT TO nemesis_api
    USING (project = ANY ((SELECT auth.current_projects())::text[]));
CREATE POLICY project_access ON file_linkings FOR SELECT TO nemesis_api
    USING (project = ANY ((SELECT auth.current_projects())::text[]));
GRANT SELECT ON file_listings, file_linkings TO nemesis_api;

-- A workflow is visible when its file is (files, not files_enriched: a workflow starts before the file is enriched)
ALTER TABLE workflows ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS project_access ON workflows;
-- An extracted file has no files row (only files_enriched), and an upload has no files_enriched row until its workflow
-- has started: a workflow is visible through either
CREATE POLICY project_access ON workflows FOR SELECT TO nemesis_api
    USING (EXISTS (SELECT 1 FROM files f WHERE f.object_id = workflows.object_id)
        OR EXISTS (SELECT 1 FROM files_enriched fe WHERE fe.object_id = workflows.object_id));
GRANT SELECT ON workflows TO nemesis_api;

-- A project's own row (its description, whether it is archived) is visible to those who can access the project
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS project_access ON projects;
CREATE POLICY project_access ON projects FOR SELECT TO nemesis_api
    USING (name = ANY ((SELECT auth.current_projects())::text[]));
GRANT SELECT ON projects TO nemesis_api;

-- The chatbot's read-only role reads every project. Row-level security denies a role that no policy names, so
-- without these chatbot_readonly would see no rows in the tables it was granted. web-api allows the chatbot only
-- to users who may see every project (chatbot:Use requires projects:AccessAll), and the chatbot narrows its
-- queries to the active project itself. Interim: the role goes away when the chatbot moves to the MCP server.
DO $$
DECLARE
    t regclass;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'files_enriched', 'enrichments', 'findings', 'file_linkings', 'findings_triage_history',
        'plaintext_content', 'chromium.cookies', 'chromium.logins'
    ]::regclass[] LOOP
        EXECUTE format('DROP POLICY IF EXISTS chatbot_read_all ON %s', t);
        EXECUTE format('CREATE POLICY chatbot_read_all ON %s FOR SELECT TO chatbot_readonly USING (true)', t);
    END LOOP;
END
$$;

-- Finding an object by the ID of something derived from it (web-api checks a download against the caller's projects)
CREATE INDEX IF NOT EXISTS idx_transforms_transform_object_id ON transforms (transform_object_id);

-- Shared configuration, the same for every project: readable, and changed only through its own routes
GRANT SELECT ON yara_rules TO nemesis_api;
-- The list of tag names, shared by every project (no project column, no row-level security): readable, and a name
-- can be added (the MCP server's tag_file adds the names it tags a file with, as the web interface does)
GRANT SELECT, INSERT ON file_tags TO nemesis_api;

-- Sequences of the tables above (INSERT needs them)
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public, chromium, dpapi TO nemesis_api;

-----------------------
-- READ-ONLY SQL FOR THE MCP SERVER (run_readonly_sql)
-----------------------
-- web-api's MCP tool run_readonly_sql (docs/mcp.md) runs SQL that a model wrote, as mcp_readonly. What this role is
-- granted is the control: SELECT on the tables listed here and nothing else (no dpapi or auth schema, no settings,
-- prompts, workflows or YARA rules), no CREATE anywhere, no temporary tables, no session advisory locks. The role
-- settings below are defaults a session could change: web-api also sets them for each call's transaction, which it
-- always rolls back.
-- It reads every project: web-api offers the tool only to callers who may see every project (mcp:RunSql requires
-- projects:AccessAll).
-- The role has no password here (so it can't log in): 05-mcp-password.sh sets one from MCP_DB_PASSWORD.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'mcp_readonly') THEN
        CREATE ROLE mcp_readonly LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
            CONNECTION LIMIT 20;
    END IF;
END
$$;

ALTER ROLE mcp_readonly SET default_transaction_read_only = on;
ALTER ROLE mcp_readonly SET statement_timeout = '15s';
ALTER ROLE mcp_readonly SET lock_timeout = '2s';
ALTER ROLE mcp_readonly SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE mcp_readonly SET search_path = public;
-- Disk a statement may spill to (sorts, hashes); only a superuser can raise it
ALTER ROLE mcp_readonly SET temp_file_limit = '1GB';

GRANT CONNECT ON DATABASE enrichment TO mcp_readonly;
GRANT USAGE ON SCHEMA public, chromium TO mcp_readonly;
GRANT SELECT ON
    files_enriched, enrichments, transforms, findings, findings_triage_history, plaintext_content,
    file_linkings, file_listings, projects, file_tags,
    chromium.logins, chromium.cookies, chromium.history, chromium.downloads
TO mcp_readonly;

-- Every role may create temporary tables (PUBLIC holds TEMPORARY on a new database), and revoking it from one role
-- alone doesn't take it away. So PUBLIC loses it, and the other login roles get it back.
REVOKE TEMPORARY ON DATABASE enrichment FROM PUBLIC;
GRANT TEMPORARY ON DATABASE enrichment TO nemesis_api, chatbot_readonly;

-- A session-level advisory lock outlives the transaction (a rollback doesn't release it) and, behind pgbouncer in
-- transaction mode, the client: a statement could hold a lock the services take (e.g. web-api's account setup) for
-- as long as the server connection lives. PUBLIC loses the functions that take one; transaction-level locks stay.
REVOKE EXECUTE ON FUNCTION
    pg_advisory_lock(bigint), pg_advisory_lock(integer, integer),
    pg_advisory_lock_shared(bigint), pg_advisory_lock_shared(integer, integer),
    pg_try_advisory_lock(bigint), pg_try_advisory_lock(integer, integer),
    pg_try_advisory_lock_shared(bigint), pg_try_advisory_lock_shared(integer, integer)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    pg_advisory_lock(bigint), pg_advisory_lock(integer, integer),
    pg_advisory_lock_shared(bigint), pg_advisory_lock_shared(integer, integer),
    pg_try_advisory_lock(bigint), pg_try_advisory_lock(integer, integer),
    pg_try_advisory_lock_shared(bigint), pg_try_advisory_lock_shared(integer, integer)
TO nemesis_api, chatbot_readonly;

-- Row-level security denies a role no policy names. These tables have policies for nemesis_api only; mcp_readonly
-- reads all of their rows. (file_tags has no row-level security.)
DO $$
DECLARE
    t regclass;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'files_enriched', 'enrichments', 'transforms', 'findings', 'findings_triage_history', 'plaintext_content',
        'file_linkings', 'file_listings', 'projects',
        'chromium.logins', 'chromium.cookies', 'chromium.history', 'chromium.downloads'
    ]::regclass[] LOOP
        EXECUTE format('DROP POLICY IF EXISTS mcp_read_all ON %s', t);
        EXECUTE format('CREATE POLICY mcp_read_all ON %s FOR SELECT TO mcp_readonly USING (true)', t);
    END LOOP;
END
$$;

-----------------------
-- MCP ACTIONS AND AGENTS: THE OWNER ONLY
-----------------------
-- mcp_actions (above) is read and written by web-api's MCP server as the owner, which row-level security does not
-- apply to. Row-level security is on with no policy, and every other role loses whatever it was given, so a role
-- that is ever granted the table by mistake still reads no row. Last in this file, after the grants on every
-- sequence above.
ALTER TABLE mcp_actions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON mcp_actions FROM PUBLIC, nemesis_api, mcp_readonly, chatbot_readonly;
REVOKE ALL ON SEQUENCE mcp_actions_id_seq FROM PUBLIC, nemesis_api, mcp_readonly, chatbot_readonly;

-- The agents' tables (AGENTS, above) the same way: the runtime and housekeeping use them as the owner. They hold model
-- input and output of every project, so neither the API's role nor the SQL tool's may read them.
ALTER TABLE agent_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_spend ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_global_pause ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON agent_definitions, agent_runs, agent_batches, agent_spend, agent_global_pause
    FROM PUBLIC, nemesis_api, mcp_readonly, chatbot_readonly;
REVOKE ALL ON SEQUENCE agent_spend_id_seq FROM PUBLIC, nemesis_api, mcp_readonly, chatbot_readonly;
