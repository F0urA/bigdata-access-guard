# Возврат рабочего стенда после показа

## Штатное завершение

1. Дождитесь завершения активного сценария. Для С3 автоматический запуск в конце возвращает Ranger Admin и исходную активную версию PAP. Признаки завершения: исходное чтение 200, расхождения 0, тревога `inactive`.
2. После опыта с репликой дождитесь 3/3. При опыте с зависимостями проверьте, что Redis, PostgreSQL, Keycloak и audit вернулись к исходному количеству реплик.
3. После перезапуска откройте только завершившиеся перенаправления. Оставьте существующие данные, PVC и Docker-тома. Синтетические каталоги и журналы сохраняют материал проверки.
4. Выполните блок контроля. Закройте свои временные перенаправления и SSH-туннель через Ctrl+C после завершения проверки. Закройте вкладки с административными сессиями.

~~~bash
kubectl --context minikube -n bigdata-real rollout status deploy/access-service --timeout=120s
kubectl --context minikube -n bigdata-real get deployment
kubectl --context minikube -n monitoring-real get deployment
docker inspect -f '{{.State.Running}}' ubi148-ranger-ranger-1
expected=$(cat "$LAB_LOG_DIR/pap-baseline.txt")
actual=$(kubectl --context minikube -n bigdata-real exec deploy/postgres -- \
  psql -XAt -U pattern_admin -d pattern -c 'SELECT version FROM matrix_versions WHERE active')
test -n "$expected" && test "$actual" = "$expected" && printf 'Исходная версия PAP %s активна\n' "$actual"
"$PYTHON_BIN" -m docs.demonstration.show baseline
"$PYTHON_BIN" -m docs.demonstration.show metrics
~~~

Проверьте `up=9/9`, `guard_ranger_admin_up=1`, нулевое расхождение, отсутствие активной тревоги и штатные 401/200/403/200. Во время репетиции исходная версия была `1`. При новом запуске используйте значение из `pap-baseline.txt`.

## Если сценарий прерван

**С3.** Если проверка ещё выполняется, дождитесь её завершения. При аварийном завершении процесса восстановите только то, что остановлено в ходе этой демонстрации. Для Ranger проверьте состояние и запустите тот же контейнер, если он остановлен этим опытом.

~~~bash
docker inspect -f '{{.State.Running}}' ubi148-ranger-ranger-1
docker start ubi148-ranger-ranger-1
kubectl --context minikube -n bigdata-real exec deploy/postgres -- \
  psql -X -U pattern_admin -d pattern -c 'SELECT version, approved_by, active FROM matrix_versions ORDER BY version DESC LIMIT 10'
~~~

Если активна временная версия именно прерванного опыта, у администратора есть разрешённое окно и известен её номер, верните исходную запись атомарно командой ниже. Введите номер временной версии, показанный в строке с `approved_by` = `ubi148 Kubernetes acceptance`. Если происхождение активной версии неясно или другой оператор в это время менял PAP, оставьте её на сверку. Строки версий сохраняются как история.

~~~bash
restore_demo_pap() {
  local baseline trial
  baseline=$(cat "$LAB_LOG_DIR/pap-baseline.txt") || return
  read -r -p 'Номер активной временной версии именно этого опыта: ' trial || return
  [[ "$baseline" =~ ^[0-9]+$ && "$trial" =~ ^[0-9]+$ && "$baseline" != "$trial" ]] || return 1
  kubectl --context minikube -n bigdata-real exec -i deploy/postgres -- \
    psql -X -v ON_ERROR_STOP=1 -U pattern_admin -d pattern \
    -v "baseline=$baseline" -v "trial=$trial" <<'SQL'
BEGIN;
LOCK TABLE matrix_versions IN SHARE ROW EXCLUSIVE MODE;
SELECT EXISTS (
  SELECT 1 FROM matrix_versions
  WHERE version = :'trial' AND active AND approved_by = 'ubi148 Kubernetes acceptance'
) AND EXISTS (
  SELECT 1 FROM matrix_versions WHERE version = :'baseline' AND NOT active
) AND (SELECT count(*) FROM matrix_versions WHERE active) = 1 AS can_restore
\gset
\if :can_restore
  UPDATE matrix_versions SET active = false WHERE version = :'trial';
  UPDATE matrix_versions SET active = true WHERE version = :'baseline';
  COMMIT;
\else
  ROLLBACK;
  \echo Условия восстановления не выполнены. Сверьте активную версию с администратором.
\endif
SQL
}
restore_demo_pap
~~~

Затем повторите блок контроля и дождитесь снятия тревоги. Если исходное значение уже активно, достаточно проверки.

**Зависимости.** Если конкретный Deployment из опыта остался с нулём реплик, восстановите его до одной только после сверки с предшествующим выводом `get deployment`. Выберите один ресурс из фактически остановленных в своём опыте.

~~~bash
read -r -p 'Deployment, остановленный этим опытом: ' demo_dep
case "$demo_dep" in
  redis|postgres|keycloak|audit)
    kubectl --context minikube -n bigdata-real scale "deploy/$demo_dep" --replicas=1
    kubectl --context minikube -n bigdata-real rollout status "deploy/$demo_dep" --timeout=180s
    ;;
  *) printf '%s\n' 'Оставьте исходный Deployment на сверку.' ;;
esac
~~~

**Реплика шлюза.** Deployment сам создаёт новый pod. При сохранении 2/3 посмотрите `kubectl --context minikube -n bigdata-real describe deployment access-service` и состояние нового pod. Дождитесь восстановившегося rollout.

**С1 и С2.** Оставьте утверждённые политики Ranger, текущие LDAP-группы и историю событий. Для повторного карантина существующего контрольного пути используйте штатную [проверку и подтверждение](COMMANDS.md#c1). Если версия или права расходятся, оставьте защитное состояние до сверки.

**Запись или холодный запуск.** Дайте штатному восстановлению завершиться. Проверка записи использует новый путь на каждом прогоне; при повторе сохраните предыдущий путь и лог. При сбое холодного запуска проверьте доступность Docker, текущий `minikube status -p minikube` и журнал последнего этапа. После подтверждения состояния профиля администратор может повторить запуск сохранённых образов `sh deploy.sh --reuse-images` из корня репозитория. Следом выполните штатный блок контроля и сравните SHA-256 исходного контрольного файла. [Порядок замеров](COMMANDS.md#extras).
