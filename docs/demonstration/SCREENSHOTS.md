# Кадры для защиты

Снимайте вывод в момент соответствующего шага. Подпишите «вживую» или «приёмка 02.12.2026», добавьте время и сценарий. Сохраняйте окно с результатом целиком. Вырежьте поля входа, персональные адреса, заголовки авторизации, токены и содержимое файлов с учётными данными. Для вывода используйте фильтры из [команд](COMMANDS.md).

| Кадр | Что должно быть видно | Где получить |
| --- | --- | --- |
| 01 | Схема с `bigdata-real`, `monitoring-real` и Docker-контуром, отдельно pod и три реплики | [Схема](../../ARCHITECTURE.md) и `kubectl get deployment,pods` |
| 02 | 401, 200, 403, 200 для штатной серии и текст синтетического файла | `show baseline` |
| 03 | Активная версия PAP, разрешения на `anon` и `pdn`, штатные группы Hadoop | SQL и `check_groups()` |
| 04 | Рекурсивная `ubi148-placement-read` и исходные строки `CHECKACCESS 200` и PEP 403 | Ranger UI или `show policy` и [приёмка С1](../../evidence/final-2026-12-02/c1/inheritance.log) |
| 05 | Точный путь, `isRecursive=false`, deny и исключения, версия движка и readback | [Политики С1](../../evidence/final-2026-12-02/c1/inheritance-corrections.json) и журнал |
| 06 | Карантин, подтверждение, `verified`, прямой 403 и 200 с SHA-256 | Живой С1 и [журнал OPEN](../../evidence/final-2026-12-02/c1/native-open.log) |
| 07 | Точная политика 13 до и после, запрет 14, один `created` на путь | [Снимки и повторный цикл](../../evidence/final-2026-12-02/README.md#нативные-политики) |
| 08 | Восстановленное LDAP-членство, RPC 0, шлюз 403, `inactive_member`, UserSync и RPC 1 | [С2](../../evidence/final-2026-12-02/c2/ldap-kerberos.log) |
| 09 | Состояния `firing` и `inactive`, метрика Ranger Admin | Вкладка Alerts и [скриншот приёмки](../../evidence/final-prometheus-ranger-alert.png) |
| 10 | Две готовые реплики при удалении pod, серия 200, три реплики после | Живой блок С3 или его протокол |
| 11 | 200 по кэшу, 403 после PAP и измеренная задержка, 200 после восстановления | [С3](../../evidence/final-2026-12-02/c3/ranger-outage.log) |
| 12 | 320 МиБ, HTTP 201 и 200, SHA-256, пиковый RSS клиента | [Журнал размещения](../../evidence/final-2026-12-02/regression/placement-320.log) |
| 13 | HTTP 403 до подтверждения, два вида HTTP 409 и обрыв записи | Тот же журнал, вывод по времени |
| 14 | Закрытые опубликованные порты, TCP из двух pod | [Изоляция](../../evidence/final-2026-12-02/regression/network.log) |
| 15 | 503 при отказе Redis/PostgreSQL и readiness 503 после истечения отдельного снимка | [Отказы зависимостей](../../evidence/k8s-dependencies-current.log) и [Compose](../../evidence/gateway-integration.log) |
| 16 | Совпавшие PVC и realm, SHA-256 до и после холодного старта | [Перезапуск](../../evidence/final-2026-12-02/regression/cold-restart.log) |
| 17 | Девять целей и витрина Grafana | [Targets](../../evidence/final-prometheus-targets.png) · [Grafana](../../evidence/final-grafana.png) |
| 18 | Строка `70 passed` и роль PostgreSQL в опыте | [pytest](../../evidence/final-2026-12-02/regression/pytest-postgresql.log) |
| 19 | Отдельная Debian VM и `PASS clean deployment` | [Протокол чистой VM](../../evidence/final-2026-12-02/clean-deploy/acceptance.log) |
