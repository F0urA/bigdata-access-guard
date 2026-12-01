#!/usr/bin/env bash
# Демонстрация сценария С2 — восстановление «неактивной» учётной записи.
# Сбой UserSync возвращает уволенному Иванову членство в группе analysts.
# Паттерн: access-service отказывает по эталону (этап 3), reconciler
# находит расхождение и удаляет лишнее членство в Ranger.
# Сценарий временно включает запись ivanov в Keycloak и при выходе
# отключает её снова.
AUTO=${1:-}
if [[ "$AUTO" != "" && "$AUTO" != "--auto" ]]; then
  echo 'Использование: bash demo/demo_c2.sh [--auto]' >&2
  exit 2
fi
source "$(dirname "$0")/lib.sh"

start_forward emulator 8000
EMU="http://127.0.0.1:$FWD_PORT"
RANGER_AUTH="admin:$(secret RANGER_PASSWORD)"
KC_ADMIN_PASSWORD=$(secret KC_BOOTSTRAP_ADMIN_PASSWORD)
SALES=/data/marts/sales/report.parquet

ranger_ivanov() {
  curl -fsS -u "$RANGER_AUTH" "$EMU/service/xusers/users" |
    jq -c '.vXUsers[] | select(.name == "ivanov")
      | {name, status, groups: .groupNameList}'
}

kc_admin_token() {
  curl -fsS -d grant_type=password -d client_id=admin-cli \
    -d username=admin -d password="$KC_ADMIN_PASSWORD" \
    "$KEYCLOAK/realms/master/protocol/openid-connect/token" |
    jq -er .access_token
}

# включение или отключение записи ivanov в каталоге Keycloak
kc_set_ivanov() {
  local admin id
  admin=$(kc_admin_token)
  id=$(curl -fsS -H "Authorization: Bearer $admin" \
    "$KEYCLOAK/admin/realms/bigdata/users?username=ivanov&exact=true" |
    jq -er '.[0].id')
  curl -fsS -X PUT -H "Authorization: Bearer $admin" \
    -H 'Content-Type: application/json' -d "{\"enabled\": $1}" \
    "$KEYCLOAK/admin/realms/bigdata/users/$id"
}

restore_keycloak() {
  kc_set_ivanov false && note 'Откат: запись ivanov в Keycloak снова отключена.'
}

printf '\nДемонстрация С2. Иванов уволен: в эталоне PAP его запись\n'
printf 'заблокирована, членства в группах нет.\n'

step '1. Исходное состояние: Иванов в Ranger заблокирован (status 0), групп нет.'
note "Ranger: $(ranger_ivanov)"
status=$(request -d grant_type=password -d client_id=hdfs-cli \
  -d username=ivanov -d password=ivanov-test \
  "$KEYCLOAK/realms/bigdata/protocol/openid-connect/token")
note "Keycloak не выдаёт токен: HTTP $status, $(jq -r '.error_description // .error' "$TMP/body")"

step '2. Сбой UserSync: запись Иванова восстановлена вместе с группой analysts.'
curl -fsS -X POST "$EMU/emulator/faults/usersync-restore/ivanov" >/dev/null
note "Ranger: $(ranger_ivanov)"
status=$(request "$EMU/webhdfs/v1$SALES?op=OPEN&user.name=ivanov")
note "Прямой запрос Иванова к хранилищу: HTTP $status — угроза реализована,"
note 'плагин Ranger снова пускает уволенного сотрудника.'

step '3. Ошибка каталога: запись Иванова включена и в Keycloak, токен получен.'
CLEANUP_HOOKS+=(restore_keycloak)
kc_set_ivanov true
IVANOV=$(token ivanov)
note 'Токен выдан — этап 1 проверки будет пройден.'

step '4. Иванов обращается к данным через access-service.'
status=$(request -H "Authorization: Bearer $IVANOV" \
  "$ACCESS/webhdfs/v1$SALES?op=OPEN")
check_http 403 "$status" 'запрос неактивной учётной записи'
note "HTTP $status: $(deny_reason)   (этап 3)"
note 'Паттерн сверяет запись с эталоном PAP, а не с Ranger и не только с каталогом.'

step '5. Запуск цикла сверки reconciler.'
note 'Штатно цикл идёт раз в RECONCILE_PERIOD = 600 с. Для показа перезапускаем'
note 'под: первый цикл выполняется сразу при старте.'
kubectl -n "$NS" rollout restart deploy/reconciler >/dev/null
kubectl -n "$NS" rollout status deploy/reconciler --timeout=2m
removed() {
  [[ "$(ranger_ivanov | jq -r '.groups | length')" == 0 ]]
}
wait_for 90 'reconciler не удалил членство' removed
note "Ranger: $(ranger_ivanov)"
status=$(request "$EMU/webhdfs/v1$SALES?op=OPEN&user.name=ivanov")
note "Прямой запрос Иванова к хранилищу теперь: HTTP $status."

step '6. Журнал audit: событие высокой важности и итог цикла.'
show_events "subject = 'ivanov' OR kind IN ('reconcile_done', 'reconcile_failed')" 6
printf '\nОжидаемо: inactive_member / removed (high, «заблокировать запись\n'
printf 'в каталоге повторно»), reconcile_done «расхождений — 1».\n'
printf 'Повторная блокировка в Keycloak — действие администратора по этому\n'
printf 'событию: паттерну не дано право записи в каталог.\n'
printf '\nДемонстрация С2 завершена.\n'
