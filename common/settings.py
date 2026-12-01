"""Параметры сервисов паттерна.

Все параметры читаются из переменных окружения: в Docker Compose они
задаются в файле docker-compose.yml, в кластере — объектами ConfigMap
и Secret. Значения по умолчанию подходят только для среды разработки.
"""
import os
from urllib.parse import quote


def env(name, default=None):
    value = os.environ.get(name, default)
    if value is None:
        raise RuntimeError("не задан параметр окружения %s" % name)
    return value


def env_float(name, default):
    return float(env(name, str(default)))


def backend_mode():
    mode = env("PATTERN_BACKEND", "secure")
    if mode not in {"secure", "emulator"}:
        raise RuntimeError("PATTERN_BACKEND должен быть secure или emulator")
    return mode


def database_url():
    """Строка подключения к PostgreSQL под учётной записью сервиса."""
    return "postgresql://%s:%s@%s:%s/%s?connect_timeout=5" % (
        quote(env("DB_USER"), safe=""), quote(env("DB_PASSWORD"), safe=""),
        env("DB_HOST", "postgres"),
        env("DB_PORT", "5432"), env("DB_NAME", "pattern"))
