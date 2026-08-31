FROM python:3.11-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY demo_api ./demo_api
COPY triage ./triage
COPY alerts ./alerts

RUN useradd -r -u 10001 appsec && chown -R appsec:appsec /app
USER appsec

EXPOSE 8000
CMD ["uvicorn", "demo_api.app:app", "--host", "0.0.0.0", "--port", "8000"]
