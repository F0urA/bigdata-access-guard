# Стенд УБИ.148 с Apache Hadoop и Ranger

Структура паттерна сохранена. Защищённый профиль разделяет проверку по эталону в access-service и авторизацию запроса на уровне HDFS. Четыре микросервиса используют PostgreSQL, Redis и Keycloak. Рабочий исходный контур v009 и текущие результаты описаны в [TEST_REPORT.md](TEST_REPORT.md).

## Требования

Для лабораторного Linux-хоста нужны Docker Engine, Compose v2, OpenSSL, Python 3.12+ и Git. Для Kubernetes нужны Minikube с драйвером Docker, CNI Calico, kubectl и PyYAML. На стенде использованы 8 vCPU, 15 ГиБ RAM и Docker Engine 26.1.5. Входные порты HDFS, LDAP, KDC и Ranger Admin остаются во внутренних сетях Docker. Для генерации конфигураций и ключей нужны права администратора лабораторного Docker.

Если Compose установлен как отдельный бинарник, задайте `COMPOSE_CLI=/полный/путь/к/docker-compose`. Скрипты запускайте из каталога `code`. Состояние, пароли и keytab создаются в `lab/state/` и исключены из Git и контекста сборки.

## HDFS, Kerberos и LDAP

```sh
sh lab/up-hdfs.sh
sh lab/seed-hdfs.sh
docker compose -f lab/compose.hdfs.yaml --profile acceptance build webhdfs-check
docker compose -f lab/compose.hdfs.yaml --profile acceptance run --interactive=false -T --rm --no-deps webhdfs-check
```

Команда наполнения выполняет Kerberos-вход администратора, дожидается выхода HDFS из safe mode, запрашивает отчёт о DataNode и фактические группы Hadoop, затем создаёт синтетический текстовый файл. Для большого файла запустите `LAB_LARGE=1 sh lab/seed-hdfs.sh` и добавьте к диагностической команде `python3 /lab/check_webhdfs.py --large`. Скрипт выводит код HTTP, объём, SHA-256 и пиковый RSS своего процесса. Проверочный контейнер и прикладной шлюз используют выделенные адреса доверенного контура.

- [Apache Hadoop Secure Mode 3.3.6](https://hadoop.apache.org/docs/r3.3.6/hadoop-project-dist/hadoop-common/SecureMode.html)
- [WebHDFS 3.3.6](https://hadoop.apache.org/docs/r3.3.6/hadoop-project-dist/hadoop-hdfs/WebHDFS.html)
- [Apache Ranger 2.7.0](https://apache.github.io/ranger/release-notes/2.7.0/)

## Ranger Admin, UserSync и HDFS Plugin

```sh
sh lab/fetch-ranger.sh
sh lab/up-ranger.sh
docker compose -f lab/compose.ranger.yaml exec -T ranger python3 /lab/ranger-check.py --provision
sh lab/up-usersync.sh
docker compose -f lab/compose.ranger.yaml exec -T ranger python3 /lab/ranger-check.py --directory
docker compose -f lab/compose.ranger.yaml exec -T ranger python3 /lab/ranger-check.py --permit-read-fixtures
docker compose -f lab/compose.ranger.yaml exec -T ranger python3 /lab/ranger-check.py --permit-placement
python3 lab/install_hdfs_plugin.py lab/state/ranger-artifacts/ranger-2.7.0-hdfs-plugin.tar.gz
docker compose -f lab/compose.hdfs.yaml restart namenode
```

Запускайте проверку REST после старта Ranger Admin, а проверку каталога после завершения первого цикла UserSync. `--provision` создаёт только лабораторный HDFS service `ubi148-hdfs`; при повторном пуске читает существующий объект. Все импорты идут из проверенных SHA-512 бинарных пакетов или закреплённого upstream-тега. Установка плагина проверяет контрольную сумму архива. Результат авторизации подтверждается по WebHDFS и журналу NameNode.

Для проверки применения запрета выполните `--policy-before` в аргументах `check_webhdfs.py` на свежем стенде. Добавьте узкую запрещающую политику командой `docker compose -f lab/compose.ranger.yaml exec -T ranger python3 /lab/ranger-check.py --protect-probe`. После обновления версии у NameNode тот же проверочный запрос с аргументом `--policy-denied` ожидает HTTP 403. `sh lab/check-ranger-outage.sh` проверяет решения по кэшу плагина при остановке только Ranger Admin и восстанавливает его после опыта.

## Kubernetes и мониторинг

Для защищённого профиля скрипт готовит пространства `bigdata-real` и `monitoring-real`. Узел Minikube с Calico должен быть выделен под учебные нагрузки. Скрипт подключает его к внутреннему контуру, ограничивает egress точными адресами и загружает четыре образа. Keycloak хранит realm в отдельной базе PostgreSQL. Скрипт применяет идемпотентные миграции к существующему тому и оставляет данные на месте.

Для нового узла подходит следующая конфигурация Minikube. На уже работающем узле переходите к настройке Ranger reader.

```sh
minikube start --driver=docker --container-runtime=containerd --cni=calico \
  --kubernetes-version=v1.32.10 --cpus=6 --memory=8192
```

```sh
python3 lab/provision-policy-reader.py
export LAB_RANGER_READ_USER=policy-reader
export LAB_RANGER_READ_PASSWORD_FILE=lab/state/ranger/policy-reader-password
sh deploy.sh
```

Из других терминалов на Debian можно открыть локальные перенаправления.

```sh
kubectl -n bigdata-real port-forward svc/keycloak 18180:8080
kubectl -n bigdata-real port-forward svc/access-service 18080:8000
kubectl -n monitoring-real port-forward svc/prometheus 19090:9090
kubectl -n monitoring-real port-forward svc/grafana 13000:3000
```

Для Python-проверок установите `requirements-dev.txt`. Выполняйте проверки последовательно на выделенном стенде. Проверка отказов удаляет один под, временно останавливает Ranger Admin и отзывает членство синтетического пользователя в тестовой версии эталона. В конце восстанавливается предыдущая утверждённая версия.

```sh
python3 lab/check_gateway.py
python3 lab/check_placement.py
python3 lab/check_k8s_read.py
python3 lab/check_k8s_failures.py
python3 lab/check_k8s_failures.py --dependencies
```

`sh lab/check-gateway-live.sh` выполняет отдельный интеграционный тест PEP в проекте `ubi148-gateway-check`. Для него нужны сгенерированный манифест `lab/state/pattern/k8s.yaml`, образы access-service и audit и собранный проверочный образ `webhdfs-check`. Проект использует собственные PostgreSQL и Redis. Скрипт проверяет штатный доступ, остановку и восстановление зависимостей и отзыв права из временной матрицы при остановленном лабораторном Ranger Admin. Порог снимка составляет 10 секунд.

Запись разрешена в `/data/marts/sales/incoming`. Вызов `PUT ...?op=MKDIRS&category=anon` создаёт каталог, затем `PUT ...?op=CREATE` с точным `Content-Length` размещает файл до 512 МиБ. Категорию файла определяет родительский каталог. До проверки объект закрыт для `GET OPEN`. Для увеличения тестового файла укажите `LAB_UPLOAD_MIB=320` перед запуском `check_placement.py`.

Для снимков откройте `http://127.0.0.1:13000/d/course-pattern` с учётной записью из лабораторного Secret. В Prometheus откройте `/targets` или выполните запрос `ALERTS{alertname="GuardRangerAdminUnavailable"}` на интервале опыта. Для работы с другого компьютера используйте локальный SSH-туннель до Debian. Примеры сняты с работающего стенда и находятся в `evidence/`.

При изменении адресов внутренних Docker-сервисов выполните `sh deploy.sh` повторно. Для остановки контейнеров с сохранением данных используйте `docker compose -f lab/compose.ranger.yaml --profile usersync stop` и `docker compose -f lab/compose.hdfs.yaml stop`.

`sh lab/check_k8s_restart.sh` использует те же переменные окружения, что и `deploy.sh`. Он останавливает рабочие контейнеры с сохранением данных, поднимает containerd и kubelet, восстанавливает имя API Minikube и пересчитывает адреса сервисов Docker. После проверки PVC и realm откройте локальные перенаправления заново и проверьте чтение через `check_gateway.py`.

## Регрессия и документация

```sh
python -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Эмулятор используется встроенными тестами прототипа. Исходные манифесты v009 и `TEST_RESULTS.md` описывают историческую конфигурацию. Для запуска текущего защищённого профиля предназначены файлы из `lab/`.

- [Архитектура](ARCHITECTURE.md)
- [Результаты испытаний](TEST_REPORT.md)
- [Ограничения](LIMITATIONS.md)
- [Изменения](CHANGELOG.md)
- [Правки для текста курсовой](COURSEWORK_CHANGES.md)
