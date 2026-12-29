CREATE TABLE IF NOT EXISTS app_metadata (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    metadata_key VARCHAR(100) NOT NULL UNIQUE,
    metadata_value TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO app_metadata (metadata_key, metadata_value)
VALUES ('application', 'Secure360')
ON CONFLICT (metadata_key) DO NOTHING;
