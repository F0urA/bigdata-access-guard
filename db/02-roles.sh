#!/bin/sh
# Учётные записи сервисов в PostgreSQL с минимально необходимыми правами.
# Пароли берутся из переменных окружения контейнера (в кластере — из Secret).
set -e
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<SQL
CREATE ROLE access_service LOGIN PASSWORD '$ACCESS_DB_PASSWORD';
CREATE ROLE policy_guard   LOGIN PASSWORD '$GUARD_DB_PASSWORD';
CREATE ROLE reconciler     LOGIN PASSWORD '$RECONCILER_DB_PASSWORD';
CREATE ROLE audit          LOGIN PASSWORD '$AUDIT_DB_PASSWORD';

-- сервис доступа только читает эталон и реестр объектов
GRANT SELECT ON matrix_versions, access_matrix, subjects,
                subject_groups, objects TO access_service;
-- сервис верификации ведёт реестр и проверенные версии политик
GRANT SELECT ON matrix_versions, access_matrix TO policy_guard;
GRANT SELECT, INSERT, UPDATE ON objects, policy_versions
    TO policy_guard;
-- сервис сверки читает эталонный перечень
GRANT SELECT ON matrix_versions, subjects, subject_groups
    TO reconciler;
-- журнал пополняется только сервисом регистрации и только добавлением
GRANT SELECT, INSERT ON audit_events TO audit;
GRANT USAGE ON SEQUENCE audit_events_id_seq TO audit;
SQL
