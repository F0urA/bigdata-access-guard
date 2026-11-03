-- Постоянное хранилище паттерна (PAP) — сущности пункта 2.1.5.
-- Эталон изменяется только выпуском новой версии: строки матрицы и
-- перечня привязаны к номеру версии и после утверждения не меняются.

CREATE TABLE matrix_versions (
    version      integer PRIMARY KEY,
    approved_by  text        NOT NULL,
    approved_at  timestamptz NOT NULL DEFAULT now(),
    active       boolean     NOT NULL DEFAULT false
);
-- активной может быть только одна версия эталона
CREATE UNIQUE INDEX one_active_version
    ON matrix_versions (active) WHERE active;

CREATE TABLE access_matrix (
    version     integer REFERENCES matrix_versions,
    group_name  text NOT NULL,
    category    text NOT NULL,
    action      text NOT NULL CHECK (action IN ('read', 'place')),
    PRIMARY KEY (version, group_name, category, action)
);

CREATE TABLE subjects (
    version  integer REFERENCES matrix_versions,
    login    text NOT NULL,
    state    text NOT NULL CHECK (state IN ('active', 'blocked')),
    PRIMARY KEY (version, login)
);

CREATE TABLE subject_groups (
    version     integer,
    login       text NOT NULL,
    group_name  text NOT NULL,
    PRIMARY KEY (version, login, group_name),
    FOREIGN KEY (version, login) REFERENCES subjects
);

CREATE TABLE objects (
    path        text PRIMARY KEY,
    category    text NOT NULL,
    state       text NOT NULL CHECK (state IN ('unverified', 'verified')),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE policy_versions (
    policy_id    bigint NOT NULL,
    version      bigint NOT NULL,
    body         jsonb  NOT NULL,
    verified_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (policy_id, version)
);

CREATE TABLE audit_events (
    id        bigserial PRIMARY KEY,
    ts        timestamptz NOT NULL DEFAULT now(),
    source    text NOT NULL,
    kind      text NOT NULL,
    severity  text NOT NULL,
    subject   text,
    object    text,
    action    text,
    result    text NOT NULL,
    reason    text
);
