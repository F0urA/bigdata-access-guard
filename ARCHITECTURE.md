# Архитектура лабораторного комплекса

## Контур на Debian

Контур `ubi148hdfs` работает во внутренней сети Docker `ubi148-backend`. В нём запущены NameNode и DataNode Apache Hadoop 3.3.6, MIT Kerberos KDC и OpenLDAP. Контур `ubi148-ranger` содержит Ranger Admin 2.7.0, UserSync и отдельную PostgreSQL. NameNode загружает политики Ranger по Kerberos. Служебные порты Docker остаются внутри стенда. Приложения паттерна работают в Minikube с Calico. Исторические Deployment v009 остановлены масштабированием до нуля.

```mermaid
flowchart LR
    Subject[Клиент с JWT] --> Check[Три реплики access-service в Kubernetes]
    Subject --> KC[Keycloak]
    KC --> LDAP
    Check --> KC
    Check --> PAP[(PostgreSQL PAP и реестр)]
    Check --> Redis[Redis]
    KC --> KDB[(База Keycloak)]
    Guard[policy-guard] --> PAP
    Guard --> Ranger
    Reconciler[reconciler] --> KC
    Reconciler --> PAP
    Check --> Audit[audit]
    Guard --> Audit
    Reconciler --> Audit
    Audit --> PAP
    Check -->|HTTPS и SPNEGO| NN[HDFS NameNode]
    Check -->|HTTPS и токен делегирования| DN[HDFS DataNode]
    Check -->|Kerberos| KDC[MIT KDC]
    DN -->|Kerberos и SASL privacy| NN
    NN -->|Hadoop LDAP Group Mapping| LDAP[OpenLDAP]
    NN -->|Загрузка политик по Kerberos| Ranger[Ranger Admin]
    LDAP -->|Импорт субъектов и групп| Sync[Ranger UserSync]
    Sync --> Ranger
    Ranger --> RDB[(PostgreSQL Ranger)]
```

Первичные данные синтетические. Hadoop получает из LDAP группы `analysts` для Петрова и `pdn_operators` для Сидоровой. В `core-site.xml` доверие к `gateway@LAB.TEST` ограничено этими группами и адресами проверочного контейнера и узла Minikube. У NameNode и DataNode собственные ключи Kerberos и сертификаты HTTPS. Доступ администратора к RPC используется для наполнения и диагностики.

## Защищённый профиль сервисов

- **access-service** проверяет RS256, `iss`, `aud`, `exp`, `iat`, `sub` и `preferred_username`. В защищённом режиме он сверяет `sub` и логин с Keycloak и читает точную запись файла из PostgreSQL. Свежий снимок эталона и группы, одновременно подтверждённые эталоном и Keycloak, обязательны. Для нового запроса требуется доступный Redis. Разрешённый `GET OPEN` проходит через SPNEGO к NameNode и через выданный им токен делегирования к одному из разрешённых DataNode. Поток закрывается при завершении и отмене запроса.
- **Размещение** начинается с проверки категории и разрешения `place` для подтверждённой группы. Первичный ключ PostgreSQL резервирует один точный путь до вызова HDFS. `CREATE` отправляет тело частями только подходящему DataNode и запрещает перезапись. После подтверждения HDFS запись становится материальной и остаётся `unverified`. Проверка родительского каталога и разрешённые переходы состояния применяются одинаково на всех репликах.
- **policy-guard** сверяет консервативную оценку чтения по точным и рекурсивным правилам с активной матрицей. Сервис переводит размещённые объекты в `verified` при успешной сверке и помещает объекты с расхождением в `quarantined`. SQL-обновление проверяет прежнее состояние и версию PAP. Учётная запись Ranger обладает ролью `ROLE_ADMIN_AUDITOR`. Фактическое решение HDFS подтверждают WebHDFS и журнал плагина.
- **reconciler** читает известные эталону субъекты и группы через отдельного клиента Keycloak с правом чтения. Выявляет активную запись при заблокированном эталоне, лишние и отсутствующие группы. Сервис доступа применяет пересечение групп и блокирует субъектов вне активного эталона независимо от цикла reconciler.
- **audit** проверяет отдельный секрет каждого отправителя и пишет события в PostgreSQL. При недоступности audit отправитель записывает событие в свой журнал. Доступность аудитора не определяет результат проверки доступа.
- **Prometheus** различает частичную деградацию Deployment, отсутствие доступных реплик и отсутствие ряда. Порог возраста снимка берётся из метрики конфигурации реплики. Для оценки состояния Ranger используется последний результат получения снимка. Grafana использует текущие ряды CPU, RAM, задержки и прикладных счётчиков.

Манифесты защищённого профиля создаются для `bigdata-real` и `monitoring-real`. Сервисы имеют тип `ClusterIP`. Администратор открывает локальные соединения через `port-forward`. Keycloak использует выделенную базу и роль PostgreSQL. Prometheus собирает метрики приложений, Keycloak, контроллеров Kubernetes и ресурсов контейнеров. Переход Kubernetes–Compose подтверждён сквозными запросами. [Результаты испытаний](TEST_REPORT.md).

OIDC-сессия, Kerberos principal, каталог LDAP и HDFS runtime-группы имеют отдельные функции. Ranger UserSync переносит пользователей и группы в административное представление Ranger. Во время авторизации HDFS NameNode самостоятельно получает группы через Hadoop Group Mapping. Время истечения снимка PAP, время жизни группового кэша Hadoop и период опроса Ranger являются независимыми параметрами. [Hadoop Group Mapping 3.3.6](https://hadoop.apache.org/docs/r3.3.6/hadoop-project-dist/hadoop-common/GroupsMapping.html) · [Apache Ranger 2.7.0](https://apache.github.io/ranger/release-notes/2.7.0/).

Состояние развёртывания каждого компонента и фактические результаты указаны в [TEST_REPORT.md](TEST_REPORT.md).
