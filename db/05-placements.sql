BEGIN;

CREATE TABLE IF NOT EXISTS placements (
    path          text PRIMARY KEY,
    kind          text NOT NULL CHECK (kind IN ('directory', 'file')),
    category      text NOT NULL CHECK (category IN ('anon', 'pdn')),
    owner_login   text NOT NULL,
    materialized  boolean NOT NULL DEFAULT false,
    state         text NOT NULL DEFAULT 'unverified' CHECK (state IN ('unverified', 'verified', 'quarantined')),
    CHECK (state <> 'verified' OR materialized)
);

GRANT SELECT, INSERT (path, kind, category, owner_login), UPDATE (materialized)
    ON placements TO access_service;
GRANT SELECT, UPDATE (state) ON placements TO policy_guard;

CREATE TABLE IF NOT EXISTS guard_hdfs_confirmations (
    path            text REFERENCES placements,
    matrix_version  integer REFERENCES matrix_versions,
    ranger_revision bigint NOT NULL CHECK (ranger_revision >= 0),
    checked_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (path, matrix_version, ranger_revision)
);

GRANT SELECT ON guard_hdfs_confirmations TO policy_guard;
ALTER TABLE guard_hdfs_confirmations
    ADD COLUMN IF NOT EXISTS policy_id bigint,
    ADD COLUMN IF NOT EXISTS policy_version bigint;

INSERT INTO placements (path, kind, category, owner_login, materialized, state)
VALUES ('/data/marts/sales/incoming', 'directory', 'anon', 'hdfs', true, 'verified')
ON CONFLICT DO NOTHING;

COMMIT;
