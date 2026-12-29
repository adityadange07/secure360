CREATE TABLE security_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 100),
    source_event_id TEXT,
    event_type TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 100),
    category TEXT NOT NULL CHECK (category IN (
        'authentication', 'endpoint', 'network', 'vulnerability', 'system', 'other'
    )),
    classification_method TEXT NOT NULL CHECK (classification_method IN ('provided', 'rule')),
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 255),
    description TEXT CHECK (description IS NULL OR length(description) <= 10000),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN (
        'open', 'investigating', 'resolved', 'false_positive'
    )),
    occurred_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL
);

CREATE UNIQUE INDEX security_events_source_dedupe_idx
    ON security_events (source, source_event_id)
    WHERE source_event_id IS NOT NULL;
CREATE INDEX security_events_occurred_at_idx ON security_events (occurred_at DESC);
CREATE INDEX security_events_category_severity_idx ON security_events (category, severity);
CREATE INDEX security_events_status_idx ON security_events (status);

CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id UUID,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX audit_logs_created_at_idx ON audit_logs (created_at DESC, id DESC);
CREATE INDEX audit_logs_actor_user_id_idx ON audit_logs (actor_user_id);
