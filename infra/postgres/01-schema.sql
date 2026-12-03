CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;

-----------------------
-- FILES
-----------------------
CREATE TABLE IF NOT EXISTS files (
    object_id UUID PRIMARY KEY,
    agent_id VARCHAR(255) NOT NULL,
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> ''),
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),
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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),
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
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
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
-- PLAINTEXT CONTENT
-----------------------
CREATE TABLE IF NOT EXISTS plaintext_content (
    object_id UUID REFERENCES files_enriched(object_id) ON DELETE CASCADE,
    chunk_number INTEGER,
    content TEXT,
    -- Use simple configuration to preserve all terms without stemming
    content_vector tsvector GENERATED ALWAYS AS (to_tsvector('simple', content)) STORED,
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
    source_pattern text DEFAULT NULL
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
    -- Only known sources: unknown-origin files are never grouped as one host
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> '' AND source <> 'unknown://unknown'),
    file_path_1 TEXT NOT NULL,
    file_path_2 TEXT NOT NULL,
    link_type VARCHAR(255),  -- Optional: to specify the type of relationship
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(source, file_path_1, file_path_2)
);

-- Create indexes for efficient lookups in both directions
CREATE INDEX IF NOT EXISTS idx_file_linkings_file_1 ON file_linkings(file_path_1);
CREATE INDEX IF NOT EXISTS idx_file_linkings_file_2 ON file_linkings(file_path_2);
CREATE INDEX IF NOT EXISTS idx_file_linkings_source ON file_linkings(source);


-----------------------
-- FILE LISTINGS
-----------------------
CREATE TABLE IF NOT EXISTS file_listings (
    listing_id BIGSERIAL PRIMARY KEY,
    -- Only known sources: unknown-origin files are never grouped as one host
    source VARCHAR(1000) NOT NULL CHECK (btrim(source) <> '' AND source <> 'unknown://unknown'),
    path TEXT NOT NULL,
    object_id UUID,
    status VARCHAR(50) NOT NULL CHECK (status IN ('needs_to_be_collected', 'not_exists', 'collected', 'not_wanted')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    path_lower TEXT GENERATED ALWAYS AS (LOWER(path)) STORED,
    UNIQUE(source, path_lower),
    FOREIGN KEY (object_id) REFERENCES files_enriched(object_id) ON DELETE CASCADE
);

-- Create indexes for efficient queries
CREATE INDEX IF NOT EXISTS idx_file_listings_source ON file_listings(source);
CREATE INDEX IF NOT EXISTS idx_file_listings_status ON file_listings(status);
CREATE INDEX IF NOT EXISTS idx_file_listings_object_id ON file_listings(object_id);
-- Create composite index for efficient path prefix queries
CREATE INDEX IF NOT EXISTS idx_file_listings_source_path ON file_listings(source, path);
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
        source,
        get_path_parent(path) as folder_path,
        get_path_depth(get_path_parent(path)) as depth
    FROM file_listings
    WHERE get_path_parent(path) != ''

    UNION

    -- Add parent folders recursively
    SELECT
        source,
        get_path_parent(folder_path) as folder_path,
        get_path_depth(get_path_parent(folder_path)) as depth
    FROM folder_paths
    WHERE get_path_parent(folder_path) != '' AND get_path_parent(folder_path) != folder_path
)
SELECT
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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),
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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),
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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),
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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),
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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),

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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),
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
    project VARCHAR(255) NOT NULL CHECK (btrim(project) <> ''),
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
    project TEXT NOT NULL CHECK (btrim(project) <> ''),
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
    project TEXT NOT NULL CHECK (btrim(project) <> ''),
    guid TEXT NOT NULL,
    key_data BYTEA NOT NULL,
    domain_controller TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project, guid)
);

CREATE TABLE IF NOT EXISTS dpapi.system_credentials (
    id SERIAL PRIMARY KEY,
    project TEXT NOT NULL CHECK (btrim(project) <> ''),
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

-- One folder level at a time (web_api file_browser_routes): files of a folder are an index range
-- (keyset-paged by path) and sub-folders are found with a loose index scan over the parent column,
-- which needs byte ("C") ordering.
CREATE INDEX IF NOT EXISTS idx_file_listings_browse
    ON file_listings (source, (file_listing_parent(path)) COLLATE "C", path);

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
