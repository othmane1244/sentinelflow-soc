#!/bin/bash
# Crée les topics Kafka du cahier des charges (section 6). Idempotent.
# La clé des messages est l'IP source : partitionner un topic suffit à monter en charge (ENF-03).
set -euo pipefail

BOOTSTRAP="${KAFKA_BOOTSTRAP:-kafka:9092}"
KT=/opt/kafka/bin/kafka-topics.sh

HOUR=3600000
DAY=$((24 * HOUR))

#        topic              partitions  retention_ms
TOPICS=(
  "raw-ssh               3  $DAY"
  "raw-web               3  $DAY"
  "raw-netflow           6  $DAY"
  "events-normalized     6  $((3 * DAY))"
  "alerts                3  $((7 * DAY))"
  "dead-letter           1  $((7 * DAY))"
  "ip-features           3  $DAY"
  "fl-model-updates      3  $DAY"
  "fl-global-model       1  $DAY"
  "incident-status       1  $((30 * DAY))"
  "response-actions      1  $((30 * DAY))"
)

for spec in "${TOPICS[@]}"; do
  read -r name partitions retention <<< "$spec"
  "$KT" --bootstrap-server "$BOOTSTRAP" --create --if-not-exists \
    --topic "$name" --partitions "$partitions" --replication-factor 1 \
    --config retention.ms="$retention"
  echo "topic $name : $partitions partitions, retention ${retention} ms"
done

"$KT" --bootstrap-server "$BOOTSTRAP" --list
