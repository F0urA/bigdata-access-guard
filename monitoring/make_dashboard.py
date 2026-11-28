import json
panels = [
 ('Решения доступа', 'sum by (result, stage) (rate(access_decisions_total[5m]))', 'reqps'),
 ('Время проверки p95', 'histogram_quantile(0.95, sum by (le) (rate(access_decision_seconds_bucket[5m])))', 's'),
 ('Возраст снимка эталона', 'access_snapshot_age_seconds', 's'),
 ('Циклы проверки политик', 'sum by (result) (rate(guard_cycles_total[5m]))', 'ops'),
 ('Расхождения при сверке', 'reconcile_discrepancies', 'short'),
 ('Возраст последней успешной сверки', 'time() - reconcile_last_success_timestamp_seconds', 's'),
 ('События аудита', 'sum by (source, kind, severity) (rate(audit_events_total[5m]))', 'ops'),
 ('CPU контейнеров', 'sum by (pod) (rate(container_cpu_usage_seconds_total{namespace="bigdata-security",container!="",container!="POD"}[5m]))', 'cores'),
 ('Память контейнеров', 'sum by (pod) (container_memory_working_set_bytes{namespace="bigdata-security",container!="",container!="POD"})', 'bytes'),
 ('Перезапуски контейнеров', 'sum by (pod) (kube_pod_container_status_restarts_total)', 'short'),
 ('Доступность метрик', 'up{job="pattern"}', 'short'),
]
dashboard = {'uid':'course-pattern','title':'Мониторинг паттерна безопасности','schemaVersion':39,'version':1,'refresh':'15s','time':{'from':'now-1h','to':'now'},'panels':[]}
for i,(title,expr,unit) in enumerate(panels):
 dashboard['panels'].append({'id':i+1,'title':title,'type':'timeseries','gridPos':{'x':(i%2)*12,'y':(i//2)*8,'w':12,'h':8},'datasource':{'type':'prometheus','uid':'prometheus'},'targets':[{'expr':expr,'refId':'A','legendFormat':'__auto'}],'fieldConfig':{'defaults':{'unit':unit},'overrides':[]}})
with open('monitoring/dashboard.json','w',encoding='utf-8') as f: json.dump(dashboard,f,ensure_ascii=False,indent=2)
