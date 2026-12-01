"""Передача событий безопасности в сервис регистрации audit."""
import logging
import os

import httpx

log = logging.getLogger("audit-client")


class AuditClient:
    def __init__(self, http: httpx.AsyncClient, url: str, source: str):
        self.http = http
        self.url = url.rstrip("/") + "/events"
        self.source = source
        token = os.getenv("AUDIT_INGEST_TOKEN")
        self.headers = {"Authorization": f"Bearer {token}"} if token else {}

    async def send(self, kind, result, *, subject=None, object=None,
                   action=None, reason=None, severity="info"):
        """Регистрирует событие и ждёт ответа 201 Created.

        Если сервис регистрации недоступен, событие пишется в журнал
        контейнера: решение о доступе уже принято, и его исход не должен
        зависеть от доступности журнала.
        """
        event = {"source": self.source, "kind": kind, "result": result,
                 "subject": subject, "object": object, "action": action,
                 "reason": reason, "severity": severity}
        try:
            resp = await self.http.post(self.url, json=event, headers=self.headers, timeout=2.0)
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            log.error("событие не зарегистрировано (%s): %s", type(exc).__name__, event)
