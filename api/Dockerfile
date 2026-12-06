FROM python:3.11.9-slim

WORKDIR /srv
COPY api/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY common /opt/cyberstream/common
RUN pip install --no-cache-dir /opt/cyberstream/common

COPY api/app /srv/app
ENV PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
