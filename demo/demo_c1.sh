#!/usr/bin/env bash
# Demonstration of C1 in the training cluster. No existing data are reset.
set -Eeuo pipefail
export LC_ALL=C.UTF-8
NS=bigdata-security
AUTO=${1:-}
if [[ "$AUTO" != "" && "$AUTO" != "--auto" ]]; then
  echo 'Использование: bash demo/demo_c1.sh [--auto]' >&2
  exit 2
fi
for cmd in kubectl minikube curl jq mktemp; do
  command -v "$cmd" >/dev/null || { echo "Не найдена команда: $cmd" >&2; exit 1; }
done
DIR="/data/marts/demo_c1_$(date +%Y%m%d%H%M%S)_$$"
FILE="$DIR/staff.parquet"
TMP=$(mktemp -d)
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  rm -rf -- "$TMP"
}
trap cleanup EXIT
step() {
  printf '\n%s\n' "$1"
  if [[ "$AUTO" != --auto ]]; then
    read -r -p 'Нажмите Enter для продолжения... ' _ || true
  fi
}
check_http() {
  local expected=$1 actual=$2 action=$3
  if [[ "$actual" != "$expected" ]]; then
    printf 'ОШИБКА: %s: ожидался HTTP %s, получен HTTP %s\n' "$action" "$expected" "$actual" >&2
    [[ -f "$TMP/body" ]] && cat "$TMP/body" >&2
    exit 1
  fi
}
request() {
  curl --max-time 15 -sS -o "$TMP/body" -w '%{http_code}' "$@"
}
# Forwarding uses local ephemeral ports and is available only to this machine.
start_forward() {
  local service=$1 remote_port=$2 log=$3
  kubectl -n "$NS" port-forward "svc/$service" ":$remote_port" >"$log" 2>&1 &
  PIDS+=("$!")
  local i
  for i in {1..50}; do
    if grep -q 'Forwarding from 127.0.0.1:' "$log"; then return 0; fi
    kill -0 "${PIDS[-1]}" 2>/dev/null || { cat "$log" >&2; return 1; }
    sleep 0.2
  done
  cat "$log" >&2
  return 1
}
start_forward emulator 8000 "$TMP/emulator.log"
start_forward policy-guard 8000 "$TMP/guard.log"
EMULATOR_PORT=$(sed -n 's/.*127\.0\.0\.1:\([0-9]*\) ->.*/\1/p' "$TMP/emulator.log" | head -n 1)
GUARD_PORT=$(sed -n 's/.*127\.0\.0\.1:\([0-9]*\) ->.*/\1/p' "$TMP/guard.log" | head -n 1)
EMU="http://127.0.0.1:$EMULATOR_PORT"
GUARD="http://127.0.0.1:$GUARD_PORT"
IP=$(minikube ip)
ACCESS="http://$IP:30080"
TOKEN=$(curl --max-time 15 -fsS -d grant_type=password -d client_id=hdfs-cli \
  -d username=petrov -d password=petrov-test \
  "http://$IP:30180/realms/bigdata/protocol/openid-connect/token" | jq -er .access_token)
printf '\nДемонстрация С1. Новый учебный объект: %s\n' "$FILE"
printf '%s\n' 'Прямые запросы ниже выполняет администратор через временный kubectl port-forward.'
printf '%s\n' 'Это контролируемый обход для опыта; обычный прямой доступ к эмулятору закрыт NetworkPolicy.'
step '1. Создаём объект напрямую в учебном эмуляторе от имени Сидоровой.'
status=$(request -X PUT "$EMU/webhdfs/v1$DIR?op=MKDIRS&user.name=sidorova")
check_http 200 "$status" 'создание каталога'
status=$(request -X PUT --data 'DEMO: fictitious personal data' "$EMU/webhdfs/v1$FILE?op=CREATE&user.name=sidorova")
check_http 201 "$status" 'создание файла'
printf 'Создан файл с условными данными. HTTP %s\n' "$status"
step '2. Без паттерна: прямая проверка унаследованных прав эмулятором.'
status=$(request "$EMU/webhdfs/v1$FILE?op=OPEN&user.name=petrov")
check_http 200 "$status" 'чтение до исправления'
printf 'Петров читает файл напрямую: HTTP %s, содержимое: ' "$status"; cat "$TMP/body"; echo
step '3. Через сервис доступа: неизвестный объект закрыт по умолчанию.'
status=$(request -H "Authorization: Bearer $TOKEN" "$ACCESS/webhdfs/v1$FILE?op=OPEN")
check_http 403 "$status" 'запрос к незарегистрированному объекту'
printf 'Через паттерн: HTTP %s, ответ: ' "$status"; jq -r .error "$TMP/body"
step '4. Администратор передаёт объект в policy-guard для проверки категории pdn.'
status=$(request -X POST -H 'Content-Type: application/json' \
  -d "{\"path\":\"$DIR\",\"category\":\"pdn\"}" "$GUARD/objects")
check_http 202 "$status" 'постановка на проверку'
printf 'Объект принят на проверку: HTTP %s\n' "$status"
verified=''
for i in {1..40}; do
  verified=$(kubectl -n "$NS" exec deploy/postgres -- psql -U pattern_admin -d pattern -tAc \
    "SELECT state FROM objects WHERE path='$DIR'" 2>/dev/null || true)
  [[ "$verified" == verified ]] && break
  sleep 1
done
[[ "$verified" == verified ]] || { echo 'Проверка не завершилась за 40 секунд. Изучите журнал policy-guard.' >&2; exit 1; }
printf '%s\n' 'Policy-guard проверил объект и устранил лишнее право.'
step '5. После исправления: прямая модель Ranger также запрещает Петрову чтение.'
status=$(request "$EMU/webhdfs/v1$FILE?op=OPEN&user.name=petrov")
check_http 403 "$status" 'прямой запрос после исправления'
printf 'Эмулятор после исправления: HTTP %s\n' "$status"
status=$(request -H "Authorization: Bearer $TOKEN" "$ACCESS/webhdfs/v1$FILE?op=OPEN")
check_http 403 "$status" 'запрос через сервис доступа после проверки'
printf 'Через сервис доступа: HTTP %s, ответ: ' "$status"; jq -r .error "$TMP/body"
step '6. Журнал событий для созданного объекта.'
kubectl -n "$NS" exec deploy/postgres -- psql -U pattern_admin -d pattern -c \
  "SELECT kind, result, subject, object, reason FROM audit_events WHERE object IN ('$DIR', '$FILE') ORDER BY id;"
printf '\n%s\n' 'Демонстрация завершена. Созданный объект и события оставлены для просмотра.'
printf 'Повторный запуск использует новое имя: %s\n' "$DIR"
