# Архитектура лабораторного комплекса

## Контур на Debian

Контур `ubi148hdfs` работает в отдельной внутренней сети Docker `ubi148-backend`. В нём запущены NameNode и DataNode Apache Hadoop 3.3.6, MIT Kerberos KDC и OpenLDAP. Контур `ubi148-ranger` содержит Ranger Admin 2.7.0, UserSync и PostgreSQL 16.16. NameNode загружает политики Ranger по Kerberos. PostgreSQL Ranger доступна только в отдельной внутренней сети Admin. Порты компонентов не публикуются на хосте. Существующий Minikube содержит исходный стенд v009.

```mermaid
flowchart LR
    Check[Проверочный клиент SecureWebHDFS] -->|HTTPS и SPNEGO| NN[HDFS NameNode]
    Check -->|HTTPS и токен делегирования| DN[HDFS DataNode]
    Check -->|Kerberos| KDC[MIT KDC]
    DN -->|Kerberos и SASL privacy| NN
    NN -->|Hadoop LDAP Group Mapping| LDAP[OpenLDAP]
    NN -->|Загрузка политик по Kerberos| Ranger[Ranger Admin]
    LDAP -->|Импорт субъектов и групп| Sync[Ranger UserSync]
    Sync --> Ranger
    Ranger --> RDB[(PostgreSQL Ranger)]
```

Первичные данные синтетические. Для чтения Петрова Hadoop получает группу `analysts` из LDAP. Для оператора Сидоровой Hadoop получает `pdn_operators`. В `core-site.xml` доверие к `gateway@LAB.TEST` ограничено адресом `172.30.148.20` и двумя группами. У NameNode и DataNode собственные ключи Kerberos и HTTPS-сертификаты. Доступ администратора к RPC используется для начального наполнения и диагностики.

## Защищённый профиль сервисов

- **access-service** проверяет RS256, `iss`, `aud`, `exp`, `iat`, `sub` и `preferred_username`. В защищённом режиме он сверяет `sub` и логин с Keycloak и читает точную запись файла из PostgreSQL. Свежий снимок эталона и группы, одновременно подтверждённые эталоном и Keycloak, обязательны. Для нового запроса требуется доступный Redis. Разрешённый `GET OPEN` проходит через SPNEGO к NameNode и через выданный им токен делегирования к одному из разрешённых DataNode. Поток закрывается при завершении и отмене запроса.
- **policy-guard** запрашивает полный снимок для конкретного сервиса Ranger HDFS и сверяет потенциально лишние разрешения на чтение с матрицей. Ограничения модели описаны в `LIMITATIONS.md`. Расхождения регистрируются в audit. Подтверждение фактического решения требует запроса к защищаемому ресурсу и журнала плагина.
- **reconciler** читает известные эталону субъекты и группы через отдельного клиента Keycloak с правом чтения. Выявляет активную запись при заблокированном эталоне, лишние и отсутствующие группы. Сервис доступа применяет пересечение групп и блокирует субъектов вне активного эталона независимо от цикла reconciler.
- **audit** пишет события в PostgreSQL. При недоступности audit отправитель пишет событие в журнал своего процесса. Решение о доступе зависит от результатов проверок и HDFS.
- **Prometheus** различает частичную деградацию Deployment, отсутствие доступных реплик и отсутствие ряда. Порог возраста снимка берётся из метрики конфигурации реплики. Для оценки состояния Ranger используется последний результат получения снимка. Grafana использует текущие ряды CPU, RAM, задержки и прикладных счётчиков.

Манифесты защищённого профиля создаются для `bigdata-real` и `monitoring-real`. Внутренние `ClusterIP` сервисы и инструменты мониторинга открываются администратору через `port-forward`. Для связи с Docker-контуром нужны подсоединение узла Minikube, правила Calico и ключи Kerberos. Путь от LDAP и Keycloak до шлюза и HDFS уже проверен в отдельном временном проекте Docker Compose. Факт клиентского dry-run и статус запуска Kubernetes приведены в отчёте.

OIDC-сессия, Kerberos principal, каталог LDAP и HDFS runtime-группы имеют отдельные функции. Ranger UserSync переносит пользователей и группы в административное представление Ranger. Во время авторизации HDFS NameNode самостоятельно получает группы через Hadoop Group Mapping. Время истечения снимка PAP, время жизни группового кэша Hadoop и период опроса Ranger являются независимыми параметрами. [Hadoop Group Mapping 3.3.6](https://hadoop.apache.org/docs/r3.3.6/hadoop-project-dist/hadoop-common/GroupsMapping.html) · [Apache Ranger 2.7.0](https://apache.github.io/ranger/release-notes/2.7.0/).

Состояние развёртывания каждого компонента и фактические результаты указаны в [TEST_REPORT.md](TEST_REPORT.md).
