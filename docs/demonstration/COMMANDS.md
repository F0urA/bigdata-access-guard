# Команды для терминалов

Команды выполняются в Bash на Debian из корня репозитория с актуальными `docs/demonstration`. В рабочем стенде этот каталог с кодом расположен в `/root/ubi148-real-lab/pattern`. Файлы `lab/state` находятся только на стенде. Отключите трассировку команд и вывод секретов перед показом.

<a id="setup"></a>

## Подготовка и готовность

В терминале A выполните блок один раз. В дополнительных терминалах повторите выбор Python и экспорт профиля из этого блока. Для переноса новых материалов на стенд достаточно каталога `docs/demonstration` из этой версии репозитория.

~~~bash
set +x
set -o pipefail
export MINIKUBE_PROFILE=minikube
export PYTHON_BIN=python3
for candidate in .venv/bin/python lab/state/venv/bin/python /root/course-project/.venv/bin/python; do
  if test -x "$candidate"; then export PYTHON_BIN="$candidate"; break; fi
done
"$PYTHON_BIN" -c 'import httpx, psycopg, yaml'
if ! docker compose version >/dev/null 2>&1; then
  export COMPOSE_CLI=/root/ubi148-real-lab/tooling/compose/usr/libexec/docker/cli-plugins/docker-compose
  test -x "$COMPOSE_CLI"
fi
hdfs_compose() {
  if test -n "${COMPOSE_CLI:-}"; then
    "$COMPOSE_CLI" -f lab/compose.hdfs.yaml "$@"
  else
    docker compose -f lab/compose.hdfs.yaml "$@"
  fi
}
export LAB_LOG_DIR="$(mktemp -d /tmp/ubi148-defense.XXXXXXXX)"
printf 'Журналы этой репетиции %s\n' "$LAB_LOG_DIR"
kubectl --context minikube -n bigdata-real get deployment,pods
kubectl --context minikube -n monitoring-real get deployment,pods
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
TZ=Europe/Moscow date -Iseconds | tee "$LAB_LOG_DIR/start.txt"
kubectl --context minikube -n bigdata-real exec deploy/postgres -- \
  psql -XAt -U pattern_admin -d pattern -c 'SELECT version FROM matrix_versions WHERE active' \
  | tee "$LAB_LOG_DIR/pap-baseline.txt"
~~~

В отдельных терминалах откройте только отсутствующие перенаправления. Ожидаемые ответы на проверки готовности — HTTP 200.

~~~bash
kubectl --context minikube -n bigdata-real port-forward --address 127.0.0.1 svc/access-service 18080:8000
kubectl --context minikube -n bigdata-real port-forward --address 127.0.0.1 svc/keycloak 18180:8080
kubectl --context minikube -n monitoring-real port-forward --address 127.0.0.1 svc/prometheus 19090:9090
kubectl --context minikube -n monitoring-real port-forward --address 127.0.0.1 svc/grafana 13000:3000
~~~

~~~bash
curl -fsS http://127.0.0.1:18080/health/ready
curl -fsS -o /dev/null http://127.0.0.1:18180/realms/bigdata/.well-known/openid-configuration
curl -fsS http://127.0.0.1:19090/-/ready
curl -fsS http://127.0.0.1:13000/api/health
"$PYTHON_BIN" -m docs.demonstration.show metrics
~~~

Для браузера на Debian откройте [Prometheus Targets](http://127.0.0.1:19090/targets), [Prometheus Alerts](http://127.0.0.1:19090/alerts) и [витрину Grafana](http://127.0.0.1:13000/d/course-pattern). Входите в Grafana до включения трансляции. В интерфейсе Ranger откройте HDFS service `ubi148-hdfs` и перейдите к списку политик с имеющейся учётной записью для чтения.

Для удалённого браузера запросите внутренний адрес Ranger на Debian. Ranger доступен через доверенное SSH-подключение. Перенаправление привязано к локальному адресу рабочей станции.

~~~bash
docker inspect -f '{{(index .NetworkSettings.Networks "ubi148-backend").IPAddress}}' ubi148-ranger-ranger-1
~~~

В PowerShell на рабочей станции введите уже используемый адрес SSH в формате `пользователь@хост` и внутренний адрес из предыдущей команды. После запуска откройте [Ranger Admin](http://127.0.0.1:16080/).

~~~powershell
$labSsh = Read-Host 'Действующее подключение SSH к Debian, пользователь@хост'
$rangerIp = Read-Host 'Внутренний адрес Ranger из docker inspect'
ssh -N -o ExitOnForwardFailure=yes -L "127.0.0.1:16080:${rangerIp}:6080" -L 127.0.0.1:19090:127.0.0.1:19090 -L 127.0.0.1:13000:127.0.0.1:13000 $labSsh
~~~

<a id="baseline"></a>

## Штатный доступ и PAP

~~~bash
"$PYTHON_BIN" -m docs.demonstration.show baseline | tee "$LAB_LOG_DIR/baseline.log"
kubectl --context minikube -n bigdata-real exec -i deploy/postgres -- \
  psql -X -v ON_ERROR_STOP=1 -U pattern_admin -d pattern <<'SQL'
SELECT v.version, a.group_name, a.category, a.action
FROM matrix_versions v JOIN access_matrix a USING (version)
WHERE v.active ORDER BY a.category, a.action, a.group_name;
SELECT s.login, s.state, g.group_name
FROM matrix_versions v JOIN subjects s USING (version)
LEFT JOIN subject_groups g ON (g.version, g.login) = (s.version, s.login)
WHERE v.active ORDER BY s.login, g.group_name;
SQL
"$PYTHON_BIN" -c 'from lab.confirm_guard_hdfs import check_groups; check_groups()'
"$PYTHON_BIN" -m docs.demonstration.show policy
~~~

Ожидаются 401 без JWT, 200 для `petrov/report.txt`, 403 для `petrov/private.txt` и 200 для `sidorova/private.txt`. Строка из `report.txt` синтетическая. Для PAP и Hadoop сравните Петрова с `analysts` и Сидорову с `pdn_operators`.

<a id="c1"></a>

## С1 и точная политика

Сначала покажите фрагменты **приёмки**. JSON можно открыть в редакторе и пролистать до `resources`, `policyItems`, `denyPolicyItems` и `denyExceptions`.

~~~bash
C1_LOG=evidence/final-2026-12-02/c1
grep -E 'Родитель anon|Вложенный каталог|Создание синтетического|Шлюз до исправления|OPEN оператора|CHECKACCESS|quarantined|native_readback|Switched policy engine|CONFIRMED|released|ranger_repair' "$C1_LOG/inheritance.log"
cat "$C1_LOG/native-open.log"
diff -u "$C1_LOG/direct-expansion-exact-before.json" "$C1_LOG/direct-expansion-exact-expanded.json"
diff -u "$C1_LOG/direct-expansion-exact-expanded.json" "$C1_LOG/direct-expansion-exact-after-correction.json"
grep -E 'direct: group|CHECKACCESS|ranger_repair|Switched policy engine' "$C1_LOG/direct-expansion.log"
cat "$C1_LOG/idempotence.log"
~~~

`diff` возвращает 1 при найденном различии. При сравнении снимков политики 13 ориентируйтесь на её ID, версию и группы. Служебные поля ответа POST, PUT и GET различаются.

Затем выполните **живые проверки результата коррекции** на рабочем стенде. На другой VM используйте запись приёмки, если эти конкретные пути отсутствуют. Запросы к WebHDFS выполняет только административный Compose-профиль `acceptance`.

~~~bash
C1_PATH=/data/marts/sales/incoming/guard-c1-6c7a16925e4a/pdn/fixture.txt
C1_DIR=${C1_PATH%/fixture.txt}
EXACT_PATH=/data/marts/sales/incoming/guard-c1-702a5f3f2e29/pdn
"$PYTHON_BIN" -m docs.demonstration.show policy | tee "$LAB_LOG_DIR/ranger-policies.log"
"$PYTHON_BIN" -m docs.demonstration.show c1-gateway | tee "$LAB_LOG_DIR/c1-gateway.log"
for login in petrov sidorova; do
  printf 'OPEN %s %s\n' "$login" "$C1_PATH"
  hdfs_compose --profile acceptance run --interactive=false -T --rm --no-deps \
    webhdfs-check python3 /lab/check_webhdfs.py --check-open "$C1_PATH" "$login" || break
done
for login in petrov sidorova; do
  printf 'CHECKACCESS %s %s\n' "$login" "$EXACT_PATH"
  hdfs_compose --profile acceptance run --interactive=false -T --rm --no-deps \
    webhdfs-check python3 /lab/check_webhdfs.py --check-access "$EXACT_PATH" "$login" || break
done
docker logs ubi148hdfs-namenode-1 2>&1 | grep 'Switched policy engine to' | tail -6
~~~

~~~bash
kubectl --context minikube -n bigdata-real exec -i deploy/postgres -- \
  psql -X -v ON_ERROR_STOP=1 -U pattern_admin -d pattern \
  -v "path=$C1_PATH" -v "parent=$C1_DIR" -v "exact=$EXACT_PATH" <<'SQL'
SELECT p.path, p.category, p.state, p.materialized,
       c.matrix_version, c.ranger_revision, c.policy_id, c.policy_version
FROM placements p LEFT JOIN guard_hdfs_confirmations c USING (path)
WHERE p.path IN (:'path', :'parent', :'exact') ORDER BY p.path, c.ranger_revision;
SELECT ts, kind, result, object, reason
FROM audit_events
WHERE source = 'policy-guard' AND object IN (:'path', :'parent', :'exact')
  AND kind IN ('placement_review', 'ranger_repair')
  AND result IN ('quarantined', 'verified', 'created', 'confirmed') ORDER BY id;
SELECT object, count(*) AS created
FROM audit_events
WHERE kind='ranger_repair' AND result='created' AND object IN (:'path', :'exact')
GROUP BY object ORDER BY object;
SQL
~~~

Повторите SQL после ещё одного фонового цикла Guard, примерно через 30–40 с. Ожидается по одному `created` на путь и прежние ID запретов. Легитимный результат для файла — 38 байт с SHA-256 `2926b38dfa35efbd5f3c68ca0dbf0bd3b8e30dc67256636686f8ee1baaf5c2c1`.

Если прямой `OPEN` уже даёт 403/200, а через шлюз Сидорова получает 403, проверьте состояние `C1_DIR`. Для этого конкретного родителя при `quarantined`, действующей исходной версии PAP и сохранённой точной политике выполните штатное подтверждение из доверенного контура. Команда проверяет решения NameNode и записывает свидетельство. Guard сам меняет состояние после сверки. При расхождении оставьте карантин и покажите запись приёмки.

~~~bash
"$PYTHON_BIN" -m lab.confirm_guard_hdfs "$C1_DIR" | tee "$LAB_LOG_DIR/c1-parent-confirmation.log"
~~~

После `CONFIRMED` проверьте тем же SQL, что родитель стал `verified`, и снова выполните `"$PYTHON_BIN" -m docs.demonstration.show c1-gateway`.

<a id="c2"></a>

## С2 и два источника членства

~~~bash
C2_LOG=evidence/final-2026-12-02/c2
cat "$C2_LOG/ldap-kerberos.log"
cat "$C2_LOG/gateway-audit.log"
"$PYTHON_BIN" -c 'from lab.confirm_guard_hdfs import check_groups; check_groups()'
docker exec ubi148hdfs-ldap-1 ldapsearch -x -LLL \
  -b 'ou=groups,dc=lab,dc=test' '(objectClass=groupOfNames)' cn member
~~~

Первые два файла — запись эксперимента с временным субъектом. Живые команды показывают группы действующих контрольных пользователей. В записи сопоставьте LDAP, результат Kerberos RPC `test -r`, HTTP 403 через шлюз, `inactive_member` и строку завершённого UserSync. `test -r` возвращает код процесса, поэтому 0 и 1 здесь означают решения Hadoop, а не HTTP-коды. Если LDAP отменил анонимное чтение группы, роль авторитетного источника можно показать выводом Hadoop Group Mapping.

<a id="c3"></a>

## С3 и отказ реплики

Только в согласованное окно на выделенном рабочем стенде. Убедитесь, что в `pap-baseline.txt` записана одна активная версия, цели Prometheus доступны, а реплик шлюза три.

В терминале A выполните автоматизированную проверку. Она заменяет pod, затем проводит С3 и возвращает исходную активную версию PAP. Строки каждого этапа видны в терминале и сохраняются в лог.

~~~bash
"$PYTHON_BIN" -u lab/check_k8s_failures.py 2>&1 | tee "$LAB_LOG_DIR/c3-replica.log"
~~~

В терминале B вручную выполните следующие наблюдения по мере появления этапов в терминале A. Для живого изменения состояния следите за вкладкой Alerts.

~~~bash
kubectl --context minikube -n bigdata-real get pods -l app=access-service
docker inspect -f '{{.State.Running}}' ubi148-ranger-ranger-1
"$PYTHON_BIN" -m docs.demonstration.show metrics
kubectl --context minikube -n bigdata-real exec deploy/postgres -- \
  psql -X -U pattern_admin -d pattern -c 'SELECT version, approved_by, active FROM matrix_versions ORDER BY version DESC LIMIT 5'
~~~

Проверьте `ready=2` и последующее `ready=3`, ранний 200 по HDFS-кэшу, 403 после отзыва, `firing` и затем `inactive`. При необходимости дождитесь нулевого `max(reconcile_discrepancies)`. Конечный шлюз снова должен ответить 200. [Порядок возврата](RESET.md).

<a id="extras"></a>

## Расширенные проверки

Проводите сценарии с отказами последовательно. Скрипты уже выводят этапы и текущие измерения. Для пошагового показа используйте отдельные терминалы наблюдения и показывайте по одному критерию.

**Запись, конкуренция и SHA-256.** Тест создаёт уникальный каталог `acceptance-…` в разрешённой области и не перезаписывает существующие пути.

~~~bash
LAB_UPLOAD_MIB=320 "$PYTHON_BIN" -u lab/check_placement.py 2>&1 | tee "$LAB_LOG_DIR/placement-320.log"
~~~

**Изоляция.** С административного хоста проверьте одно разрешённое назначение для двух уже существующих pod. Команда из `reconciler` ожидает тайм-аут, из шлюза — успех. Вывод фиксирует проверенный сетевой маршрут. Обычным пользователям доступен только маршрут через шлюз.

~~~bash
docker network inspect ubi148-backend --format '{{.Internal}}'
for container in ubi148hdfs-namenode-1 ubi148hdfs-datanode-1 ubi148hdfs-kdc-1 ubi148hdfs-ldap-1 ubi148-ranger-ranger-1; do
  printf '%s: ' "$container"
  if test -z "$(docker port "$container")"; then printf 'нет опубликованных портов\n'; else docker port "$container"; fi
done
NN_IP=$(docker inspect -f '{{(index .NetworkSettings.Networks "ubi148-backend").IPAddress}}' ubi148hdfs-namenode-1)
test -n "$NN_IP"
kubectl --context minikube -n bigdata-real exec -i deploy/reconciler -- python - "$NN_IP" <<'PY'
import socket, sys
try:
    with socket.create_connection((sys.argv[1], 9871), 3):
        raise SystemExit("FAIL: неожиданное соединение с HDFS")
except TimeoutError:
    print("PASS: TCP 9871 из reconciler фильтруется")
PY
kubectl --context minikube -n bigdata-real exec deploy/access-service -- \
  python -c 'import socket,sys; s=socket.create_connection((sys.argv[1],9871),3); s.close(); print("PASS: TCP 9871 из PEP доступен")' "$NN_IP"
~~~

**Отказы зависимостей.** В этом блоке скрипт последовательно останавливает Redis, PostgreSQL, Keycloak и audit, перед следующим опытом восстанавливает предыдущий Deployment. Redis, PostgreSQL и Keycloak дают 503, audit оставляет 200 и локальный журнал. Короткий порог снимка в 10 секунд проверен отдельно в Compose-проекте. Продемонстрируйте его записанный результат как отдельный опыт.

~~~bash
"$PYTHON_BIN" -u lab/check_k8s_failures.py --dependencies 2>&1 | tee "$LAB_LOG_DIR/dependencies.log"
grep -E 'Readiness after PAP snapshot expired|безопасно отклонил запрос|Легитимное чтение' \
  evidence/gateway-integration.log | tail -14
~~~

Откройте перенаправление Keycloak заново, если оно закрылось при остановке pod. Повторите базовую проверку и дождитесь штатного ответа.

В штатном профиле через Prometheus можно увидеть настроенный предел возраста снимка `300` с. Для отдельного повторного запуска опыта с порогом 10 с используется `sh lab/check-gateway-live.sh` в отдельное окно с подготовленным манифестом и образами. Инструкция и предпосылки приведены в [корневом README](../../README.md).

~~~bash
curl -fsSG http://127.0.0.1:19090/api/v1/query \
  --data-urlencode 'query=max(access_snapshot_max_age_seconds)'
~~~

**Холодный перезапуск.** В согласованное окно проверьте SHA-256 до остановки, дождитесь результата скрипта, заново откройте перенаправления и прочитайте тот же файл. По умолчанию команда `hash` использует файл из принятого опыта на рабочем стенде. Для нового файла подставьте полный путь `stream.bin` из фактической строки CREATE, сохраняя значение `--path` в обоих измерениях.

~~~bash
"$PYTHON_BIN" -m docs.demonstration.show hash | tee "$LAB_LOG_DIR/hash-before.log"
export LAB_RANGER_READ_USER=policy-reader
export LAB_RANGER_READ_PASSWORD_FILE=lab/state/ranger/policy-reader-password
export LAB_RANGER_REPAIR_PASSWORD_FILE=lab/state/ranger/policy-guard-writer-password
sh lab/check_k8s_restart.sh 2>&1 | tee "$LAB_LOG_DIR/cold-restart.log"
~~~

После открытия перенаправлений заново:

~~~bash
"$PYTHON_BIN" -m docs.demonstration.show hash | tee "$LAB_LOG_DIR/hash-after.log"
diff -u "$LAB_LOG_DIR/hash-before.log" "$LAB_LOG_DIR/hash-after.log"
"$PYTHON_BIN" -m docs.demonstration.show metrics
~~~

**Pytest с живой PostgreSQL.** Откройте дополнительное перенаправление в отдельном терминале. В другом выполните тесты от роли `policy_guard` и скройте запуск от трассировки. Интеграционный тест запрашивает состояние реестра без записи.

~~~bash
kubectl --context minikube -n bigdata-real port-forward --address 127.0.0.1 svc/postgres 15432:5432
~~~

~~~bash
set +x
"$PYTHON_BIN" - <<'PY' | tee "$LAB_LOG_DIR/pytest-postgresql.log"
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

password = Path("lab/state/pattern/GUARD_DB_PASSWORD").read_text().strip()
dsn = "postgresql://policy_guard:" + quote(password, safe="") + "@127.0.0.1:15432/pattern"
env = dict(os.environ, TEST_GUARD_DATABASE_URL=dsn)
raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", "-q", "tests"], env=env))
PY
~~~

Норма — 70 passed и предупреждение Starlette о TestClient. Закройте только перенаправление PostgreSQL, открытое для показа.

**Независимая VM.** На выступлении откройте ранее полученную запись. Повторный запуск развёртывания проводится на отдельной чистой Debian 13 VM, вне тайминга защиты.

~~~bash
tail -24 evidence/final-2026-12-02/clean-deploy/acceptance.log
cat evidence/final-2026-12-02/clean-deploy/provenance.log
~~~

Норма предыдущего опыта — `PASS clean deployment`, 70 тестов и девять целей. Рабочий стенд и отдельная VM имеют свои версии политик, пути и замеры.
