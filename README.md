# Паттерн безопасности СРД хранилища больших данных (УБИ.148)

Исходный код микросервисов к разделу 3 курсовой работы.

| Каталог | Содержание |
|---|---|
| `access_service/` | сервис доступа (PEP + PDP), комплексная проверка из 6 этапов |
| `policy_guard/` | сервис верификации — сценарий С1 |
| `reconciler/` | сервис сверки — сценарий С2 |
| `audit/` | сервис регистрации событий |
| `common/` | общие модули: клиент audit, клиент Ranger Admin, параметры |
| `emulator/` | эмулятор Ranger Admin и WebHDFS — тестовая среда, не часть паттерна |
| `db/` | схема PostgreSQL, учётные записи сервисов, эталон |
| `keycloak/` | область `bigdata` с тестовыми субъектами |
| `k8s/`, `kustomization.yaml` | манифесты Kubernetes, пространство имён `bigdata-security` |
| `tests/` | модульные и сценарные тесты (pytest) |

## Тесты

```sh
python -m venv .venv
.venv/bin/pip install -r requirements-dev.txt     # Windows: .venv\Scripts\pip
.venv/bin/python -m pytest tests -q
```

## Среда разработки

```sh
docker compose up --build
```

## Кластер (ВМ с Minikube)

```sh
sh deploy.sh        # Minikube, сборка образов, kubectl apply -k .
```

Токен субъекта (тестовые пароли — в `keycloak/realm-bigdata.json`):

```sh
KC=$(minikube ip):30180
TOKEN=$(curl -s -d grant_type=password -d client_id=hdfs-cli \
  -d username=petrov -d password=petrov-test \
  http://$KC/realms/bigdata/protocol/openid-connect/token | jq -r .access_token)
curl -H "Authorization: Bearer $TOKEN" \
  "http://$(minikube ip):30080/webhdfs/v1/data/marts/sales/report.parquet?op=OPEN"
```

## Развёртывание и мониторинг

На сервере Debian требуются Docker, Minikube, kubectl и OpenSSL. Команда `sh deploy.sh` собирает пять образов на хосте, загружает их в Minikube, применяет манифесты и развёртывает мониторинг в пространстве `monitoring`. Для NetworkPolicy нужен CNI Calico. Скрипт создаёт кластер, только если Minikube ещё не запущен. Для повторной установки только мониторинга: `sh monitoring/deploy.sh`.

В составе мониторинга: Prometheus (NodePort 30090, хранение на PVC 5 ГиБ, срок хранения 7 суток), Grafana (NodePort 30300) и kube-state-metrics. Панель `Мониторинг паттерна безопасности` содержит решения доступа, задержку, возраст эталона, циклы guard, расхождения reconciler, аудит, CPU, память, перезапуски и доступность сбора метрик. Prometheus автоматически обнаруживает все реплики микросервисов. Правила `ReconcilerStale`, `ReconcilerUnavailable` и `PatternTargetDown` видны в Prometheus в разделе Alerts; внешний канал доставки оповещений не настроен.

Пароль администратора Grafana создаётся при первом развёртывании. Получить его на сервере:

```sh
kubectl -n monitoring get secret grafana-credentials -o jsonpath='{.data.password}' | base64 -d; echo
```

Вход в Grafana — `admin`. Доступ можно организовать через SSH-туннель, используя IP узла из `minikube ip` (на локальном компьютере подставить его в команду):

```sh
ssh -L 3000:<MINIKUBE_IP>:30300 -L 9090:<MINIKUBE_IP>:30090 root@10.24.252.202
```

После подключения открыть `http://localhost:3000` для Grafana и `http://localhost:9090` для Prometheus. Аналогично доступны NodePort 30080 (сервис доступа) и 30180 (Keycloak). Keycloak и пароли субъектов, эмулятор и сетевые настройки рассчитаны на учебный стенд. Панель Grafana задаётся файлом `monitoring/dashboard.json`; изменения в Grafana без отдельного сохранения могут потеряться при пересоздании пода.

### Демонстрация

Пошаговый показ сценариев С1–С3 и мониторинга – `demo/DEMO.md` (скрипты `demo/demo_c1.sh`, `demo_c2.sh`, `demo_c3.sh`). Список снимков экрана для пояснительной записки – `demo/SCREENSHOTS.md`.

### Проверка

```sh
python -m pytest tests -q
# Дополнительно: настоящая инициализированная PostgreSQL с правами policy_guard
TEST_GUARD_DATABASE_URL='postgresql://policy_guard:...@HOST:5432/pattern' python -m pytest tests -q
kubectl -n bigdata-security get pods
kubectl -n monitoring get pods,pvc
```

Интеграционный тест PostgreSQL пропускается, если переменная не задана. Приёмочные эксперименты С1 и С2 изменяют данные учебного стенда, а проверка отказа Redis временно прерывает обработку запросов; выполнять их следует в тестовой среде. PostgreSQL хранит данные на отдельном PVC. Эмулятор и Keycloak в режиме разработки не предназначены для постоянного хранения состояния после пересоздания их подов.
