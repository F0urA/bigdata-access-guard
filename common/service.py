"""Общая обвязка FastAPI-приложений паттерна: метрики и проверки живости."""
import logging

from fastapi import FastAPI
from prometheus_client import make_asgi_app


def create_app(name, lifespan=None):
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    # WebHDFS использует токен делегирования в query string DataNode.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    app = FastAPI(title=name, lifespan=lifespan)
    app.mount("/metrics", make_asgi_app())

    @app.get("/health/live")
    async def live():
        return {"status": "ok"}

    return app
