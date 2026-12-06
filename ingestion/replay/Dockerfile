FROM python:3.11.9-slim

WORKDIR /app
COPY ingestion/replay/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY common /opt/cyberstream/common
RUN pip install --no-cache-dir /opt/cyberstream/common

COPY ingestion/replay/replay_producer.py /app/replay_producer.py
ENV PYTHONUNBUFFERED=1
CMD ["python", "replay_producer.py"]
