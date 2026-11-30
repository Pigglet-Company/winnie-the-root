FROM python:3.12.8-slim-bookworm@sha256:2199a62885a12290dc9c5be3ca0681d367576ab7bf037da120e564723292a2f0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Usuario sin privilegios; /uploads queda a su nombre (un volumen nuevo hereda este propietario)
RUN groupadd --system --gid 10001 hpweb \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin hpweb \
 && mkdir -p /app /uploads \
 && chown 10001:10001 /uploads \
 && chmod 0750 /uploads

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app/ ./app/

USER 10001:10001
EXPOSE 8080

# Solo abre el socket (sin petición HTTP) para no ensuciar los logs con eventos de salud
# Latido: un GET desde loopback deja un evento en web.jsonl cada 10 s (rule.id request.sensor_health);
# si el señuelo cae, el hueco se ve en el panel y lo diagnostica tools/visibility.py.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=2).close()"]

# Un solo worker: la rotación de web.jsonl no es segura con varios procesos
CMD ["python", "-m", "uvicorn", "app.main:create_app", "--factory", \
     "--host", "0.0.0.0", "--port", "8080", \
     "--no-server-header", "--no-access-log", "--no-proxy-headers", "--ws", "none", \
     "--limit-concurrency", "256", "--timeout-keep-alive", "5", "--log-level", "warning"]
