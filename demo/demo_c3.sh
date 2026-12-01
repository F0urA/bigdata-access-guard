#!/usr/bin/env bash
# Демонстрация сценария С3 — отказ управляющего контура.
# Часть 1: отказ PIP (Redis)            -> безопасный отказ 503, этап 2.
# Часть 2: отказ Ranger Admin           -> чтение продолжается по эталону PAP,
#                                          новый объект остаётся закрытым.
# Часть 3: сетевая политика             -> обход паттерна к хранилищу невозможен.
# Часть 4 (флаг --long, ~2 мин): отказ PAP (PostgreSQL) -> реплики access-service
#          исключаются из балансировки по устаревшему снимку эталона.
# Все остановленные компоненты восстанавливаются при выходе.
AUTO=""
LONG=""
for arg in "$@"; do
  case "$arg" in
    --auto) AUTO=--auto ;;
    --long) LONG=1 ;;
    *) echo 'Использование: bash demo/demo_c3.sh [--auto] [--long]' >&2; exit 2 ;;
  esac
done
source "$(dirname "$0")/lib.sh"

start_forward emulator 8000
EMU="http://127.0.0.1:$FWD_PORT"
PETROV=$(token petrov)
SIDOROVA=$(token sidorova)
SALES=/data/marts/sales/report.parquet
DIR="/data/marts/c3_$(date +%H%M%S)_$$"

read_sales() {
  request -H "Authorization: Bearer $PETROV" "$ACCESS/webhdfs/v1$SALES?op=OPEN"
}

scale() {
  kubectl -n "$NS" scale "deploy/$1" --replicas="$2" >/dev/null
  if [[ "$2" == 0 ]]; then
    kubectl -n "$NS" wait --for=delete pod -l "app=$1" --timeout=90s >/dev/null 2>&1 || true
  else
    kubectl -n "$NS" rollout status "deploy/$1" --timeout=3m
  fi
}

restore_redis() { scale redis 1; }
restore_admin() {
  curl -fsS -X POST "$EMU/emulator/faults/admin-down?on=false" >/dev/null &&
    note 'Откат: Ranger Admin снова доступен.'
}

printf '\nДемонстрация С3. Паттерн работает по принципу fail-closed:\n'
printf 'при отказе источника данных запрос отклоняется, а не пропускается.\n'

# ------------------------------------------------------------ часть 1
step '1.1. Исходное состояние: Петров читает обезличенный отчёт через паттерн.'
status=$(read_sales)
check_http 200 "$status" 'исходное чтение'
note "HTTP $status, содержимое: $(cat "$TMP/body")"

step '1.2. Отказ PIP: останавливаем Redis (атрибуты субъектов и объектов).'
CLEANUP_HOOKS+=(restore_redis)
scale redis 0
kubectl -n "$NS" get deploy redis
status=$(read_sales)
check_http 503 "$status" 'чтение при отказе Redis'
note "HTTP $status: $(deny_reason)   (этап 2, безопасный отказ)"
note 'Без атрибутов паттерн не принимает решение и не пропускает запрос.'

step '1.3. Восстановление Redis.'
scale redis 1
ok_again() { [[ "$(read_sales)" == 200 ]]; }
wait_for 60 'чтение не восстановилось' ok_again
note 'Чтение снова разрешено: HTTP 200.'

# ------------------------------------------------------------ часть 2
step '2.1. Отказ Ranger Admin (сервер политик недоступен).'
CLEANUP_HOOKS+=(restore_admin)
curl -fsS -X POST "$EMU/emulator/faults/admin-down?on=true" >/dev/null
status=$(request -u "admin:$(secret RANGER_PASSWORD)" \
  "$EMU/service/plugins/policies/download/hadoopdev")
note "REST API Ranger Admin: HTTP $status"

step '2.2. Чтение через паттерн продолжается: решение — по эталону PAP.'
status=$(read_sales)
check_http 200 "$status" 'чтение при отказе Ranger Admin'
note "HTTP $status — access-service не зависит от Ranger Admin."

step '2.3. Новый каталог pdn при недоступном Ranger Admin остаётся закрытым.'
status=$(request -X PUT -H "Authorization: Bearer $SIDOROVA" \
  "$ACCESS/webhdfs/v1$DIR?op=MKDIRS&category=pdn")
check_http 200 "$status" 'размещение каталога'
sleep 3
status=$(request -H "Authorization: Bearer $SIDOROVA" \
  "$ACCESS/webhdfs/v1$DIR?op=LISTSTATUS")
check_http 403 "$status" 'чтение непроверенного каталога'
note "Чтение каталога даже оператором ПДн: HTTP $status: $(deny_reason)"
note 'policy-guard не смог проверить объект — он закрыт до проверки (этап 4).'

step '2.4. reconciler при отказе Ranger Admin сообщает о сбое сверки.'
kubectl -n "$NS" rollout restart deploy/reconciler >/dev/null
kubectl -n "$NS" rollout status deploy/reconciler --timeout=2m
failed() {
  [[ -n "$(psql_pattern -tAc "SELECT id FROM audit_events WHERE
    kind='reconcile_failed' AND ts > now() - interval '2 minutes' LIMIT 1")" ]]
}
wait_for 60 'нет события reconcile_failed' failed
show_events "kind IN ('verification_failed', 'reconcile_failed')" 4

step '2.5. Восстановление Ranger Admin: policy-guard проверяет отложенный объект.'
restore_admin
verified() {
  [[ "$(psql_pattern -tAc "SELECT state FROM objects WHERE path='$DIR'")" == verified ]]
}
note 'Ожидание очередного цикла policy-guard (GUARD_POLL_PERIOD = 30 с)...'
wait_for 90 'объект не проверен' verified
show_events "object = '$DIR'" 6

# ------------------------------------------------------------ часть 3
step '3. Сетевая политика: под вне паттерна обращается к хранилищу напрямую.'
note 'Временный под без метки сервиса паттерна (образ curlimages/curl):'
kubectl -n "$NS" run "np-test-$$" --rm -i --restart=Never --quiet \
  --image=curlimages/curl:8.11.1 -- sh -c '
    echo "  к access-service: $(curl -s -m 5 -o /dev/null -w "%{http_code}" http://access-service:8000/health/live)";
    echo "  к хранилищу (emulator): $(curl -s -m 5 -o /dev/null -w "%{http_code}" http://emulator:8000/health/live || true)"' ||
  true
note 'Ожидаемо: access-service — 200; emulator — 000 (соединение не установлено).'
note 'Прямой доступ к HDFS закрыт — условие применения паттерна (п. 2.1.1).'

# ------------------------------------------------------------ часть 4
if [[ -n "$LONG" ]]; then
  restore_age() {
    kubectl -n "$NS" patch configmap pattern-config --type merge \
      -p '{"data":{"SNAPSHOT_MAX_AGE":"300"}}' >/dev/null
    scale postgres 1
    kubectl -n "$NS" rollout restart deploy/access-service >/dev/null
    kubectl -n "$NS" rollout status deploy/access-service --timeout=3m
    note 'Откат: PostgreSQL запущен, SNAPSHOT_MAX_AGE = 300 с.'
  }
  step '4.1. Отказ PAP. Для показа предельный возраст снимка снижаем до 40 с.'
  CLEANUP_HOOKS+=(restore_age)
  kubectl -n "$NS" patch configmap pattern-config --type merge \
    -p '{"data":{"SNAPSHOT_MAX_AGE":"40"}}' >/dev/null
  kubectl -n "$NS" rollout restart deploy/access-service >/dev/null
  kubectl -n "$NS" rollout status deploy/access-service --timeout=3m
  scale postgres 0
  note 'PostgreSQL остановлен. В Grafana растёт «Возраст снимка эталона».'

  step '4.2. Через ~40 с реплики access-service перестают быть готовыми.'
  notready() {
    [[ "$(kubectl -n "$NS" get pods -l app=access-service \
      -o jsonpath='{.items[*].status.containerStatuses[0].ready}')" != *true* ]]
  }
  wait_for 120 'реплики остались готовыми' notready
  kubectl -n "$NS" get pods -l app=access-service
  status=$(read_sales)
  note "Запрос через Service: HTTP $status (000 — готовых реплик нет)."
  note 'Реплика с устаревшим эталоном не принимает решений (этап 2, fail-closed).'

  step '4.3. Восстановление PostgreSQL и прежнего предельного возраста.'
  restore_age
  CLEANUP_HOOKS=("${CLEANUP_HOOKS[@]/restore_age}")
  wait_for 60 'чтение не восстановилось' ok_again
  note 'Чтение снова разрешено: HTTP 200.'
fi

printf '\nДемонстрация С3 завершена.\n'
