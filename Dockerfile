# Единый образ для сервисов паттерна; сервис выбирается аргументом сборки:
#   docker build --build-arg SERVICE=access_service -t pattern/access-service:1.0 .
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    UVICORN_HOST=0.0.0.0 UVICORN_PORT=8000
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
ARG SERVICE
ARG WITH_KERBEROS=0
RUN if [ "$WITH_KERBEROS" = 1 ]; then \
      apt-get update && apt-get install -y --no-install-recommends libkrb5-dev libc6-dev gcc && \
      pip install --no-cache-dir gssapi==1.10.1 && \
      apt-get purge -y libkrb5-dev libc6-dev gcc && rm -rf /var/lib/apt/lists/*; \
    fi
ENV SERVICE=${SERVICE}
COPY common/ common/
COPY ${SERVICE}/ ${SERVICE}/
# процесс сервиса работает от непривилегированного пользователя
RUN useradd --uid 10001 --no-create-home pattern
USER 10001
EXPOSE 8000
CMD ["sh", "-c", "exec uvicorn ${SERVICE}.app.main:app"]
