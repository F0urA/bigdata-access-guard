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

INSERT INTO placements (path, kind, category, owner_login, materialized, state)
VALUES ('/data/marts/sales/incoming', 'directory', 'anon', 'hdfs', true, 'verified')
ON CONFLICT DO NOTHING;

COMMIT;
