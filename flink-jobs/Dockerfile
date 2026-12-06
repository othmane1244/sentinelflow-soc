# Image Flink + PyFlink + connecteur Kafka + ONNX Runtime, commune au
# JobManager, au TaskManager et au conteneur de soumission des jobs.
FROM flink:1.18.1-scala_2.12-java11

USER root
# L'image de base (Ubuntu 22.04) fournit Python 3.10, supporté par PyFlink 1.18
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pip python-is-python3 curl \
 && rm -rf /var/lib/apt/lists/*

COPY flink-jobs/requirements.txt /tmp/requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip pip3 install --default-timeout=300 --retries 30 -r /tmp/requirements.txt

ARG KAFKA_CONNECTOR=3.1.0-1.18
RUN curl -fsSL --retry 20 --retry-delay 10 --retry-all-errors -o /opt/flink/lib/flink-sql-connector-kafka-${KAFKA_CONNECTOR}.jar \
    https://repo1.maven.org/maven2/org/apache/flink/flink-sql-connector-kafka/${KAFKA_CONNECTOR}/flink-sql-connector-kafka-${KAFKA_CONNECTOR}.jar

COPY common /opt/cyberstream/common
# Pas de « pip install » : le pip 22.0 d'Ubuntu 22.04 ignore [project] et installe un paquet
# « UNKNOWN » vide. Un fichier .pth rend le module visible à tout python3, y compris aux
# workers Beam lancés par le TaskManager.
RUN echo /opt/cyberstream/common > /usr/local/lib/python3.10/dist-packages/cyberstream_common.pth \
 && python3 -c "import cyberstream_common.parsers, cyberstream_common.inference"

COPY flink-jobs /opt/cyberstream/flink-jobs

RUN mkdir -p /opt/flink/checkpoints /opt/cyberstream/models \
 && chown -R flink:flink /opt/flink/checkpoints /opt/cyberstream
