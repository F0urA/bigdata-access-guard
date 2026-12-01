#!/usr/bin/env bash
# Общие функции демонстрационных сценариев С1–С3.
# Подключается командой «source demo/lib.sh» из demo_c1.sh, demo_c2.sh, demo_c3.sh.
set -Eeuo pipefail
export LC_ALL=C.UTF-8
NS=bigdata-security
AUTO=${AUTO:-}
TMP=$(mktemp -d)
PIDS=()
CLEANUP_HOOKS=()

for cmd in kubectl minikube curl jq mktemp base64; do
  command -v "$cmd" >/dev/null || { echo "Не найдена команда: $cmd" >&2; exit 1; }
done

# при выходе: откат изменений сценария, затем остановка port-forward
cleanup() {
  local hook
  for hook in "${CLEANUP_HOOKS[@]}"; do
    [[ -n "$hook" ]] && { "$hook" || true; }
  done
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  rm -rf -- "$TMP"
}
trap cleanup EXIT

# заголовок шага и пауза до нажатия Enter (без паузы при --auto)
step() {
  printf '\n\033[1m%s\033[0m\n' "$1"
  if [[ "$AUTO" != --auto ]]; then
    read -r -p 'Нажмите Enter для продолжения... ' _ || true
  fi
}

note() { printf '  %s\n' "$*"; }

# HTTP-запрос: тело ответа — в $TMP/body, на выходе — код ответа;
# при обрыве соединения curl выводит код 000
request() {
  : >"$TMP/body"
  curl --max-time 15 -s -o "$TMP/body" -w '%{http_code}' "$@" || true
}

check_http() {
  local expected=$1 actual=$2 action=$3
  if [[ "$actual" != "$expected" ]]; then
    printf 'ОШИБКА: %s: ожидался HTTP %s, получен HTTP %s\n' \
      "$action" "$expected" "$actual" >&2
    [[ -f "$TMP/body" ]] && cat "$TMP/body" >&2
    exit 1
  fi
}

# текст отказа сервиса доступа: {"error": "..."}
deny_reason() { jq -r '.error // .' "$TMP/body" 2>/dev/null || cat "$TMP/body"; }

# значение из секрета стенда
secret() {
  kubectl -n "$NS" get secret pattern-secrets \
    -o "jsonpath={.data.$1}" | base64 -d
}

# временный port-forward к сервису; локальный порт — в FWD_PORT.
# Вызывается без $(...), иначе процесс не попадёт в PIDS и не будет остановлен.
# Нужен для служебных обращений к эмулятору и policy-guard:
# port-forward идёт через API-сервер и NetworkPolicy не проходит.
start_forward() {
  local service=$1 remote_port=$2 log="$TMP/forward-$1.log" i
  kubectl -n "$NS" port-forward "svc/$service" ":$remote_port" >"$log" 2>&1 &
  PIDS+=("$!")
  for i in {1..50}; do
    if grep -q 'Forwarding from 127.0.0.1:' "$log"; then
      FWD_PORT=$(sed -n 's/.*127\.0\.0\.1:\([0-9]*\) ->.*/\1/p' "$log" | head -n 1)
      return 0
    fi
    kill -0 "${PIDS[-1]}" 2>/dev/null || { cat "$log" >&2; return 1; }
    sleep 0.2
  done
  cat "$log" >&2
  return 1
}

IP=$(minikube ip)
ACCESS="http://$IP:30080"
KEYCLOAK="http://$IP:30180"

# токен субъекта из Keycloak (клиент hdfs-cli, пароль «<логин>-test»)
token() {
  curl --max-time 15 -fsS -d grant_type=password -d client_id=hdfs-cli \
    -d username="$1" -d password="$1-test" \
    "$KEYCLOAK/realms/bigdata/protocol/openid-connect/token" |
    jq -er .access_token
}

# запрос к PostgreSQL (PAP и журнал audit) от имени администратора БД
psql_pattern() {
  kubectl -n "$NS" exec deploy/postgres -- \
    psql -U pattern_admin -d pattern "$@"
}

# последние события журнала audit по условию SQL
show_events() {
  psql_pattern -c "SELECT id, to_char(ts, 'HH24:MI:SS') AS time, source,
    kind, severity, result, subject, object, reason
    FROM audit_events WHERE $1 ORDER BY id DESC LIMIT ${2:-10};"
}

# ожидание условия: wait_for <секунд> <сообщение> <команда...>
wait_for() {
  local limit=$1 msg=$2 i
  shift 2
  for ((i = 0; i < limit; i++)); do
    if "$@"; then return 0; fi
    sleep 1
  done
  echo "Не дождались за $limit с: $msg" >&2
  return 1
}
