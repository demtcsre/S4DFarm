FROM python:3.9-slim

ENV PYTHONPATH=/app:${PYTHONPATH}

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chmod=+x ./docker/celery/entrypoint.sh /entrypoint.sh

CMD ["/entrypoint.sh"]
