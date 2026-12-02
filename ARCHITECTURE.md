# Архитектура лабораторного комплекса

## Контур на Debian

Контур `ubi148hdfs` работает во внутренней сети Docker `ubi148-backend`. В нём запущены NameNode и DataNode Apache Hadoop 3.3.6, MIT Kerberos KDC и OpenLDAP. Контур `ubi148-ranger` содержит Ranger Admin 2.7.0, UserSync и отдельную PostgreSQL. NameNode загружает политики Ranger по Kerberos. Служебные порты Docker остаются внутри стенда. Приложения паттерна и мониторинг работают в Minikube с Calico.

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

    subgraph Monitoring["monitoring-real"]
        Prom[Prometheus]
        Grafana[Grafana]
        KSM[kube-state-metrics]
        Grafana -->|PromQL| Prom
        Prom -.->|состояние объектов| KSM
    end
    Prom -.->|/metrics| Check
    Prom -.->|/metrics| Guard
    Prom -.->|/metrics| Reconciler
    Prom -.->|/metrics| Audit
    Prom -.->|метрики Keycloak| KC
    Prom -.->|CPU и память| CAdvisor[cAdvisor]
```

Первичные данные синтетические. Hadoop получает из LDAP группы `analysts` для Петрова и `pdn_operators` для Сидоровой. В `core-site.xml` доверие к `gateway@LAB.TEST` ограничено этими группами и адресами проверочного контейнера и узла Minikube. У NameNode и DataNode собственные ключи Kerberos и сертификаты HTTPS. Доступ администратора к RPC используется для наполнения и диагностики.

## Защищённый профиль сервисов

- **access-service** проверяет RS256, `iss`, `aud`, `exp`, `iat`, `sub` и `preferred_username`. В защищённом режиме он сверяет `sub` и логин с Keycloak и читает точную запись файла из PostgreSQL. Свежий снимок эталона и группы, одновременно подтверждённые эталоном и Keycloak, обязательны. Для нового запроса требуется доступный Redis. Разрешённый `GET OPEN` проходит через SPNEGO к NameNode и через выданный им токен делегирования к одному из разрешённых DataNode. Поток закрывается при завершении и отмене запроса.
- **Размещение** начинается с проверки категории и разрешения `place` для подтверждённой группы. Первичный ключ PostgreSQL резервирует один точный путь до вызова HDFS. `CREATE` отправляет тело частями только подходящему DataNode и запрещает перезапись. После подтверждения HDFS запись становится материальной и остаётся `unverified`. Проверка родительского каталога и разрешённые переходы состояния применяются одинаково на всех репликах.
- **policy-guard** сверяет потенциальные разрешения чтения по точным и рекурсивным правилам с активной матрицей, фиксирует источник расхождения и помещает затронутые размещённые объекты в `quarantined`. Ranger читается под `ROLE_ADMIN_AUDITOR`. Для исправления применяется отдельная учётная запись администратора политик одного сервиса `ubi148-hdfs`. Сервис добавляет запрет с приоритетом override на точный путь и проверяет документ повторным GET. PostgreSQL проверяет предыдущее состояние и активную версию PAP при каждом переходе.
- **reconciler** читает известные эталону субъекты и группы через отдельного клиента Keycloak с правом чтения. Регистрирует активность заблокированных по эталону записей и их фактическое членство, лишние и отсутствующие группы. Сервис доступа применяет пересечение групп и блокирует субъектов вне активного эталона независимо от цикла reconciler. Изменения авторитетного LDAP выполняет администратор каталога.
- **audit** проверяет отдельный секрет каждого отправителя и пишет события в PostgreSQL. При недоступности audit отправитель записывает событие в свой журнал. Доступность аудитора не определяет результат проверки доступа.
- **Prometheus** различает частичную деградацию Deployment, отсутствие доступных реплик и отсутствие ряда. Порог возраста снимка берётся из метрики конфигурации реплики. Для оценки состояния Ranger используется последний результат получения снимка. Grafana использует текущие ряды CPU, RAM, задержки и прикладных счётчиков.

В исправлении применяются `policyType=0`, `policyPriority=1`, `isRecursive=false`, один `denyPolicyItems` на чтение и `denyExceptions` для актуальных групп и пользователя HDFS. Нижестоящие разрешения для исключений оценивает штатный движок Ranger. Штатные политики с обычным приоритетом анализируются консервативно с учётом литеральных путей и рекурсии. Их запреты и исключения могут уже ограничивать отмеченные allow. Обнаружение неподдерживаемой нативной модели переводит управляемые объекты в карантин. [Исходники Apache Ranger 2.7.0](https://github.com/apache/ranger/tree/release-ranger-2.7.0).

Имя исправления определяется SHA-256 пути. Уникальность активной политики обеспечивает в том числе ограничение Ranger на сервис и подпись ресурса. Guard перечитывает текущий эталон и версию Ranger перед созданием и сверяет документ по имени после записи. Изменение администратором и ответы с неопределённым исходом обрабатываются новым циклом. Право записи в коде исправления ограничено POST запрета по актуальному PAP. Если ранее созданный запрет расходится с активным эталоном, объект остаётся в карантине до административной сверки. Один цикл записывает максимум один запрет на согласованном снимке. [Схема базы Ranger 2.7.0](https://github.com/apache/ranger/blob/release-ranger-2.7.0/security-admin/db/postgres/optimized/current/ranger_core_db_postgres.sql).

Свидетельство HDFS связывает точный путь, версию PAP, версию сервиса Ranger и, для исправления, идентификатор и версию документа. Его записывает `lab.confirm_guard_hdfs` из административной среды после подтверждения переключения Ranger policy engine в NameNode, проверки кэша и двух фактических решений WebHDFS. Policy Guard имеет право чтения таблицы свидетельств. Для уже опубликованного пути доказательство сохраняет силу при неизменном подтверждённом документе и совпадении исключений с действующей матрицей. [WebHDFS CHECKACCESS](https://hadoop.apache.org/docs/r3.3.6/hadoop-project-dist/hadoop-hdfs/WebHDFS.html#Check_access).

Манифесты защищённого профиля создаются для `bigdata-real` и `monitoring-real`. Сервисы имеют тип `ClusterIP`. Администратор открывает локальные соединения через `port-forward`. Keycloak использует выделенную базу и роль PostgreSQL. Prometheus собирает метрики приложений, Keycloak, контроллеров Kubernetes и ресурсов контейнеров. Переход Kubernetes–Compose подтверждён сквозными запросами. [Результаты испытаний](TEST_REPORT.md).

OIDC-сессия, Kerberos principal, каталог LDAP и HDFS runtime-группы имеют отдельные функции. Ranger UserSync переносит пользователей и группы в административное представление Ranger. Во время авторизации HDFS NameNode самостоятельно получает группы через Hadoop Group Mapping. Время истечения снимка PAP, время жизни группового кэша Hadoop и период опроса Ranger являются независимыми параметрами. [Hadoop Group Mapping 3.3.6](https://hadoop.apache.org/docs/r3.3.6/hadoop-project-dist/hadoop-common/GroupsMapping.html) · [Apache Ranger 2.7.0](https://apache.github.io/ranger/release-notes/2.7.0/).

Состояние развёртывания каждого компонента и фактические результаты указаны в [TEST_REPORT.md](TEST_REPORT.md).
