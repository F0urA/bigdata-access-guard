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
