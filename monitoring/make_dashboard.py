"""Генерация панели Grafana monitoring/dashboard.json.

Запуск из каталога code: python monitoring/make_dashboard.py
"""
import json

NS = 'namespace="bigdata-security",container!="",container!="POD"'
READY = ('kube_pod_status_ready{namespace="bigdata-security",'
         'pod=~"access-service-.*",condition="true"}')

# заголовок, запрос PromQL, единица измерения, тип панели
PANELS = [
    ('Готовые реплики access-service', 'sum(%s)' % READY, 'short', 'stat'),
    ('Отказы по этапам за 15 мин',
     'sum by (stage) (increase(access_decisions_total{result="denied"}[15m]))',
     'short', 'bargauge'),
    ('Решения доступа', 'sum by (result, stage) (rate(access_decisions_total[5m]))',
     'reqps', 'timeseries'),
    ('Время проверки p95',
     'histogram_quantile(0.95, sum by (le) (rate(access_decision_seconds_bucket[5m])))',
     's', 'timeseries'),
    ('Возраст снимка эталона', 'access_snapshot_age_seconds', 's', 'timeseries'),
    ('Циклы проверки политик', 'sum by (result) (rate(guard_cycles_total[5m]))',
     'ops', 'timeseries'),
    ('Расхождения при сверке', 'reconcile_discrepancies', 'short', 'timeseries'),
    ('Возраст последней успешной сверки',
     'time() - reconcile_last_success_timestamp_seconds', 's', 'timeseries'),
    ('События аудита', 'sum by (source, kind, severity) (rate(audit_events_total[5m]))',
     'ops', 'timeseries'),
    ('CPU контейнеров',
     'sum by (pod) (rate(container_cpu_usage_seconds_total{%s}[5m]))' % NS,
     'cores', 'timeseries'),
    ('Память контейнеров',
     'sum by (pod) (container_memory_working_set_bytes{%s})' % NS,
     'bytes', 'timeseries'),
    ('Перезапуски контейнеров', 'sum by (pod) (kube_pod_container_status_restarts_total)',
     'short', 'timeseries'),
    ('Доступность метрик', 'up{job="pattern"}', 'short', 'timeseries'),
]


def panel(i, title, expr, unit, kind):
    # две верхние панели-индикатора — в одну строку, графики — по два в ряд
    if i < 2:
        pos = {'x': i * 12, 'y': 0, 'w': 12, 'h': 5}
    else:
        j = i - 2
        pos = {'x': (j % 2) * 12, 'y': 5 + (j // 2) * 8, 'w': 12, 'h': 8}
    defaults = {'unit': unit}
    if kind == 'stat':
        defaults['thresholds'] = {'mode': 'absolute', 'steps': [
            {'color': 'red', 'value': None}, {'color': 'green', 'value': 1}]}
    return {'id': i + 1, 'title': title, 'type': kind, 'gridPos': pos,
            'datasource': {'type': 'prometheus', 'uid': 'prometheus'},
            'targets': [{'expr': expr, 'refId': 'A', 'legendFormat': '__auto'}],
            'fieldConfig': {'defaults': defaults, 'overrides': []}}


dashboard = {'uid': 'course-pattern', 'title': 'Мониторинг паттерна безопасности',
             'schemaVersion': 39, 'version': 2, 'refresh': '15s',
             'time': {'from': 'now-1h', 'to': 'now'},
             'panels': [panel(i, *p) for i, p in enumerate(PANELS)]}

with open('monitoring/dashboard.json', 'w', encoding='utf-8', newline='\n') as f:
    json.dump(dashboard, f, ensure_ascii=False, indent=2)
