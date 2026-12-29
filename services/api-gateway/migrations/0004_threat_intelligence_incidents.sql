CREATE TABLE threat_indicators (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ipv4', 'ipv6', 'domain', 'sha256')),
    indicator_value TEXT NOT NULL CHECK (length(indicator_value) BETWEEN 1 AND 253),
    source TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 100),
    confidence SMALLINT NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (indicator_type, indicator_value, source)
);

CREATE INDEX threat_indicators_value_idx ON threat_indicators (indicator_type, indicator_value);
CREATE INDEX threat_indicators_created_at_idx ON threat_indicators (created_at DESC);

CREATE TABLE incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 255),
    description TEXT CHECK (description IS NULL OR length(description) <= 10000),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'open' CHECK (
        status IN ('open', 'investigating', 'contained', 'resolved', 'closed')
    ),
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX incidents_status_updated_at_idx ON incidents (status, updated_at DESC);

CREATE TABLE incident_events (
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_id UUID NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
    linked_by UUID REFERENCES users(id) ON DELETE SET NULL,
    linked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (incident_id, event_id)
);

CREATE INDEX incident_events_event_id_idx ON incident_events (event_id);
