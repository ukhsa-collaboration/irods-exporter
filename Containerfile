FROM docker.io/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --system --gid 10001 exporter \
    && useradd --system --uid 10001 --gid exporter --no-create-home exporter

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=exporter:exporter irods_exporter.py .

USER 10001:10001

EXPOSE 9856

ENTRYPOINT ["python3", "/app/irods_exporter.py"]
