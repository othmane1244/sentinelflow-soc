"""Outils communs aux trois jobs Flink : environnement, DDL des tables Kafka.

Tous les réglages viennent de variables d'environnement (ENF-03) :
FLINK_PARALLELISM, CHECKPOINT_INTERVAL_MS, WATERMARK_DELAY_S,
SINK_DELIVERY_GUARANTEE, KAFKA_BOOTSTRAP.
"""
from __future__ import annotations

import os

from pyflink.datastream import CheckpointingMode, StreamExecutionEnvironment
from pyflink.table import EnvironmentSettings, StreamTableEnvironment

KAFKA = os.getenv("KAFKA_BOOTSTRAP", "kafka:9092")


def env_int(name: str, default: int) -> int:
    return int(os.getenv(name, str(default)))


WATERMARK_DELAY_S = env_int("WATERMARK_DELAY_S", 2)
SINK_GUARANTEE = os.getenv("SINK_DELIVERY_GUARANTEE", "at-least-once")

# Horodatage ISO 8601 UTC à la milliseconde, comme dans le schéma commun
NOW_ISO = "DATE_FORMAT(CAST(CURRENT_TIMESTAMP AS TIMESTAMP(3)), 'yyyy-MM-dd''T''HH:mm:ss.SSS''Z''')"


def create_table_env(job_name: str) -> StreamTableEnvironment:
    env = StreamExecutionEnvironment.get_execution_environment()
    env.set_parallelism(env_int("FLINK_PARALLELISM", 2))
    # ENF-04 : checkpoint toutes les 30 s ; ENF-05 : offsets Kafka et état
    # restaurés ensemble -> chaque message est pris en compte une seule fois.
    env.enable_checkpointing(env_int("CHECKPOINT_INTERVAL_MS", 30000), CheckpointingMode.EXACTLY_ONCE)
    checkpoints = env.get_checkpoint_config()
    checkpoints.set_min_pause_between_checkpoints(5000)
    checkpoints.set_checkpoint_timeout(120000)
    checkpoints.set_tolerable_checkpoint_failure_number(3)

    t_env = StreamTableEnvironment.create(env, environment_settings=EnvironmentSettings.in_streaming_mode())
    conf = t_env.get_config()
    conf.set("pipeline.name", job_name)
    conf.set("table.local-time-zone", "UTC")
    # Une partition Kafka sans trafic ne doit pas bloquer les watermarks
    conf.set("table.exec.source.idle-timeout", os.getenv("SOURCE_IDLE_TIMEOUT", "1 s"))
    # Agrégation de fenêtre en UNE phase (après le shuffle). En deux phases, la pré-agrégation
    # locale vit dans la sous-tâche source et n'est vidée que quand le watermark de CETTE
    # sous-tâche avance : si ses partitions se taisent après une attaque, ses tranches restent
    # bloquées puis arrivent en retard chez l'agrégateur global (fenêtres perdues, R3 à 30 s
    # au lieu de ~5 s sur un vrai nmap). Après le shuffle, les canaux inactifs sont ignorés.
    conf.set("table.optimizer.agg-phase-strategy", os.getenv("AGG_PHASE_STRATEGY", "ONE_PHASE"))
    # Lots Python courts : la latence compte plus que le débit brut
    conf.set("python.fn-execution.bundle.size", "500")
    conf.set("python.fn-execution.bundle.time", "100")
    return t_env


def _with(options: dict) -> str:
    body = ",\n  ".join(f"'{k}' = '{v}'" for k, v in options.items())
    return f"WITH (\n  {body}\n)"


def source_options(topic: str, group: str, value_format: str = "json") -> str:
    options = {
        "connector": "kafka",
        "topic": topic,
        "properties.bootstrap.servers": KAFKA,
        "properties.group.id": group,
        "properties.isolation.level": "read_committed",
        # Réponses de fetch bornées (50 Mio par défaut) : moins de mémoire directe pendant
        # le rattrapage d'un arriéré, après une panne.
        "properties.fetch.max.bytes": "8388608",
        "properties.max.partition.fetch.bytes": "2097152",
        "properties.auto.offset.reset": "earliest",
        "scan.startup.mode": "group-offsets",
        "scan.topic-partition-discovery.interval": "60 s",
        "value.format": value_format,
    }
    if value_format == "json":
        options.update({
            "value.json.ignore-parse-errors": "true",
            "value.json.fail-on-missing-field": "false",
        })
    return _with(options)


def sink_options(topic: str, key_field: str, value_format: str = "json",
                 fields_include: str = "ALL", txn_prefix: str = "cs") -> str:
    """Sink Kafka clé = IP source (ordre par IP garanti dans une partition).

    at-least-once (défaut) : les messages sont visibles immédiatement ; les
    doublons possibles après une reprise portent le même identifiant
    déterministe et sont écrasés dans Elasticsearch / ignorés par l'API.
    exactly-once : transactions Kafka validées à chaque checkpoint, donc une
    latence de visibilité égale à CHECKPOINT_INTERVAL_MS (incompatible avec
    l'objectif < 5 s si l'intervalle reste à 30 s).
    """
    options = {
        "connector": "kafka",
        "topic": topic,
        "properties.bootstrap.servers": KAFKA,
        "key.format": "raw",
        "key.fields": key_field,
        "value.format": value_format,
        "value.fields-include": fields_include,
        "sink.delivery-guarantee": SINK_GUARANTEE,
    }
    if value_format == "json":
        options["value.json.timestamp-format.standard"] = "ISO-8601"
    if SINK_GUARANTEE == "exactly-once":
        options["sink.transactional-id-prefix"] = f"{txn_prefix}-{topic}"
        options["properties.transaction.timeout.ms"] = "900000"
    return _with(options)


def events_source_ddl(name: str, group: str) -> str:
    """Table sur events-normalized, avec temps d'événement et watermark."""
    return f"""
CREATE TABLE {name} (
  `event_id`  STRING,
  `timestamp` STRING,
  `ts_ms`     BIGINT,
  `source`    STRING,
  `src_ip`    STRING,
  `dst_ip`    STRING,
  `dst_port`  INT,
  `protocol`  STRING,
  `action`    STRING,
  `user`      STRING,
  `http`      ROW<`method` STRING, `path` STRING, `status` INT, `bytes` BIGINT,
                  `user_agent` STRING, `signature` STRING>,
  `features`  MAP<STRING, DOUBLE>,
  `label`     STRING,
  `rowtime` AS TO_TIMESTAMP_LTZ(`ts_ms`, 3),
  `proctime` AS PROCTIME(),
  WATERMARK FOR `rowtime` AS `rowtime` - INTERVAL '{WATERMARK_DELAY_S}' SECOND
) {source_options('events-normalized', group)}
"""


ALERT_COLUMNS = """
  `alert_id`   STRING,
  `timestamp`  STRING,
  `ts_ms`      BIGINT,
  `severity`   STRING,
  `type`       STRING,
  `detector`   STRING,
  `src_ip`     STRING,
  `dst_ip`     STRING,
  `score`      DOUBLE,
  `mitre`      ROW<`technique` STRING, `name` STRING>,
  `evidence`   ARRAY<STRING>,
  `status`     STRING,
  `event_time` STRING,
  `details`    MAP<STRING, STRING>"""


def alerts_sink_ddl(name: str, txn_prefix: str) -> str:
    return f"CREATE TABLE {name} ({ALERT_COLUMNS}\n) {sink_options('alerts', 'src_ip', txn_prefix=txn_prefix)}"


def alerts_source_ddl(name: str, group: str, delay_s: int) -> str:
    return f"""
CREATE TABLE {name} ({ALERT_COLUMNS},
  `rowtime` AS TO_TIMESTAMP_LTZ(`ts_ms`, 3),
  `proctime` AS PROCTIME(),
  WATERMARK FOR `rowtime` AS `rowtime` - INTERVAL '{delay_s}' SECOND
) {source_options('alerts', group)}
"""
