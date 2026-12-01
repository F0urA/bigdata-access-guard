#!/usr/bin/env bash
# Демонстрация сценария С1 — ошибочное наследование политики.
# Часть А: без паттерна. Каталог с ПДн создаётся прямо в хранилище,
#          рекурсивная политика открывает его аналитику.
# Часть Б: с паттерном. Тот же сценарий через access-service; policy-guard
#          получает уведомление о новом объекте и закрывает лишнее право.
# Данные стенда не сбрасываются: каждый запуск создаёт новые каталоги.
AUTO=${1:-}
if [[ "$AUTO" != "" && "$AUTO" != "--auto" ]]; then
  echo 'Использование: bash demo/demo_c1.sh [--auto]' >&2
  exit 2
fi
source "$(dirname "$0")/lib.sh"

RUN="$(date +%H%M%S)_$$"
DIR_A="/data/marts/c1_nopattern_$RUN"
DIR_B="/data/marts/c1_pattern_$RUN"
start_forward emulator 8000
EMU="http://127.0.0.1:$FWD_PORT"
PETROV=$(token petrov)
SIDOROVA=$(token sidorova)

printf '\nДемонстрация С1. Рекурсивная политика marts-recursive открывает\n'
printf 'чтение /data/marts группам analysts и pdn_operators.\n'
printf 'Петров (analysts) не должен читать данные категории pdn.\n'

# --------------------------------------------------------------- часть А
step 'А1. Без паттерна: Сидорова создаёт каталог и файл с ПДн прямо в хранилище.'
note 'Обращение к эмулятору HDFS идёт через служебный port-forward:'
note 'так моделируется хранилище, к которому паттерн не подключён.'
status=$(request -X PUT "$EMU/webhdfs/v1$DIR_A?op=MKDIRS&user.name=sidorova")
check_http 200 "$status" 'создание каталога'
status=$(request -X PUT --data 'DEMO: условные персональные данные' \
  "$EMU/webhdfs/v1$DIR_A/staff.parquet?op=CREATE&user.name=sidorova")
check_http 201 "$status" 'создание файла'
note "Создан файл $DIR_A/staff.parquet (HTTP $status)"

step 'А2. Угроза реализована: Петров читает файл с ПДн напрямую.'
status=$(request "$EMU/webhdfs/v1$DIR_A/staff.parquet?op=OPEN&user.name=petrov")
check_http 200 "$status" 'чтение без паттерна'
note "HTTP $status, содержимое: $(cat "$TMP/body")"
note 'Новый каталог попал под рекурсивную политику, события в Ranger Admin нет.'

step 'А3. Тот же файл через access-service: объекта нет в реестре — отказ.'
status=$(request -H "Authorization: Bearer $PETROV" \
  "$ACCESS/webhdfs/v1$DIR_A/staff.parquet?op=OPEN")
check_http 403 "$status" 'чтение незарегистрированного объекта'
note "HTTP $status: $(deny_reason)   (этап 4, запрет по умолчанию)"

# --------------------------------------------------------------- часть Б
step 'Б1. С паттерном: Сидорова создаёт каталог категории pdn через access-service.'
status=$(request -X PUT -H "Authorization: Bearer $SIDOROVA" \
  "$ACCESS/webhdfs/v1$DIR_B?op=MKDIRS&category=pdn")
check_http 200 "$status" 'размещение каталога'
note "HTTP $status: $(cat "$TMP/body")"
note 'access-service создал каталог, записал категорию (SETXATTR)'
note 'и уведомил policy-guard; объект внесён в реестр как «не проверен».'
status=$(request -X PUT -H "Authorization: Bearer $SIDOROVA" \
  --data 'DEMO: условные персональные данные' \
  "$ACCESS/webhdfs/v1$DIR_B/staff.parquet?op=CREATE")
check_http 201 "$status" 'создание файла через паттерн'
note "Файл $DIR_B/staff.parquet создан (HTTP $status)"

step 'Б2. Петров запрашивает файл через access-service.'
status=$(request -H "Authorization: Bearer $PETROV" \
  "$ACCESS/webhdfs/v1$DIR_B/staff.parquet?op=OPEN")
check_http 403 "$status" 'чтение нового объекта'
note "HTTP $status: $(deny_reason)"
note 'Пока объект не проверен — отказ на этапе 4; после проверки — на этапе 5.'

step 'Б3. policy-guard проверяет объект по эталонной матрице.'
state() {
  [[ "$(psql_pattern -tAc "SELECT state FROM objects WHERE path='$DIR_B'" \
    2>/dev/null)" == verified ]]
}
wait_for 60 'policy-guard не отметил объект проверенным' state
note 'Объект проверен. Лишнее право группы analysts закрыто запретом в Ranger:'
curl -fsS -u "admin:$(secret RANGER_PASSWORD)" \
  "$EMU/service/plugins/policies/download/hadoopdev" |
  jq -c --arg p "$DIR_B" '.policies[] | select(.resources.path.values[0] == $p)
    | {name, deny: .denyPolicyItems[0].groups}'

step 'Б4. Повторный запрос Петрова через access-service.'
note 'Атрибуты объекта кэшируются в Redis до ATTRS_TTL = 60 с,'
note 'поэтому ждём ответа этапа 5.'
stage5() {
  status=$(request -H "Authorization: Bearer $PETROV" \
    "$ACCESS/webhdfs/v1$DIR_B/staff.parquet?op=OPEN")
  [[ "$status" == 403 && "$(deny_reason)" == матрица* ]]
}
wait_for 75 'нет ответа этапа 5' stage5
note "HTTP $status: $(deny_reason)   (этап 5)"

step 'Б5. Даже в обход паттерна хранилище больше не отдаёт файл Петрову.'
status=$(request "$EMU/webhdfs/v1$DIR_B/staff.parquet?op=OPEN&user.name=petrov")
check_http 403 "$status" 'прямой запрос после исправления'
note "Эмулятор HDFS: HTTP $status — сработал запрет policy-guard в Ranger."
status=$(request -H "Authorization: Bearer $SIDOROVA" \
  "$ACCESS/webhdfs/v1$DIR_B/staff.parquet?op=OPEN")
check_http 200 "$status" 'чтение оператором ПДн'
note "Сидорова (pdn_operators) читает файл через паттерн: HTTP $status."

step 'Б6. Журнал audit по объекту части Б.'
show_events "object LIKE '$DIR_B%'" 12
printf '\nОжидаемо: access_decision denied:403 (этап 4), inheritance_fixed,\n'
printf 'object_verified, access_decision denied:403 (этап 5), allowed:200.\n'
printf '\nДемонстрация С1 завершена. Каталоги оставлены для просмотра:\n  %s\n  %s\n' \
  "$DIR_A" "$DIR_B"
