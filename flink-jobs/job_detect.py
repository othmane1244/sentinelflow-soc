"""Job Flink 2 — features par IP et détection ML.

events-normalized  ->  ip-features  (EF-07)
                   ->  alerts       (EF-08, EF-09, EF-11)

1. Features par IP source sur fenêtres glissantes de 60 s, pas de 10 s
   (HOP en Flink SQL, exécuté dans la JVM) : nombre d'événements, de ports
   et de destinations distincts, échecs d'authentification, octets envoyés,
   réponses HTTP 4xx et 5xx.
2. Pour chaque flux réseau : inférence ONNX du classifieur XGBoost puis de
   l'autoencodeur, dans une fonction table Python. Les modèles sont chargés
   une seule fois par tâche dans open(), puis rechargés à chaud si
   models/metadata.json change de version (EF-18).
3. Une seule alerte ML par (IP, type, détecteur, gravité, minute) : la première,
   émise sans attendre (déduplication ROW_NUMBER sur le temps de traitement).
"""
import os

from pyflink.table import DataTypes
from pyflink.table.udf import TableFunction, udtf

from cs_flink import NOW_ISO, create_table_env, events_source_ddl, alerts_sink_ddl, sink_options


class MlDetect(TableFunction):
    def __init__(self, models_dir: str):
        self.models_dir = models_dir
        self.detector = None

    def open(self, function_context):
        from cyberstream_common.inference import Detector

        self.detector = Detector(self.models_dir)

    def eval(self, event_id, features):
        if not features:
            return
        alert = self.detector.detect(event_id, features)
        if alert is None:
            return
        yield (
            alert["alert_id"], alert["severity"], alert["type"], alert["detector"], alert["score"],
            alert["technique"], alert["technique_name"], alert["class"], alert["probability"],
            alert["ae_error"],
        )


ML_RESULT_TYPES = [
    DataTypes.STRING(), DataTypes.STRING(), DataTypes.STRING(), DataTypes.STRING(), DataTypes.DOUBLE(),
    DataTypes.STRING(), DataTypes.STRING(), DataTypes.STRING(), DataTypes.DOUBLE(), DataTypes.DOUBLE(),
]


ML_DEDUP_LABEL = "first per src_ip/type/detector/severity/minute"


def main() -> None:
    t_env = create_table_env("cyberstream-2-detect")
    # État de la déduplication ML : une clé par (IP, type, ..., minute), inutile après la
    # minute écoulée. Sans TTL, il grossirait sans fin. Les fenêtres HOP ne sont pas
    # concernées (leur état est libéré par le watermark).
    t_env.get_config().set("table.exec.state.ttl", os.getenv("ML_DEDUP_STATE_TTL", "3 min"))
    models_dir = os.getenv("MODELS_DIR", "/opt/cyberstream/models")
    t_env.create_temporary_function("ml_detect", udtf(MlDetect(models_dir), result_types=ML_RESULT_TYPES))

    t_env.execute_sql(events_source_ddl("events", "cs-detect"))
    t_env.execute_sql(alerts_sink_ddl("alerts_out", "cs-detect"))
    t_env.execute_sql(f"""
CREATE TABLE ip_features_out (
  `src_ip`          STRING,
  `window_start`    TIMESTAMP(3),
  `window_end`      TIMESTAMP(3),
  `events`          BIGINT,
  `distinct_ports`  BIGINT,
  `distinct_dsts`   BIGINT,
  `auth_failed`     BIGINT,
  `auth_fail_ratio` DOUBLE,
  `bytes_sent`      DOUBLE,
  `http_4xx`        BIGINT,
  `http_5xx`        BIGINT
) {sink_options('ip-features', 'src_ip', txn_prefix='cs-detect')}
""")

    statements = t_env.create_statement_set()

    # --- EF-07 : features par IP, fenêtre glissante 60 s / pas 10 s
    statements.add_insert_sql("""
INSERT INTO ip_features_out
SELECT
  `src_ip`, window_start, window_end,
  COUNT(*),
  COUNT(DISTINCT `dst_port`),
  COUNT(DISTINCT `dst_ip`),
  CAST(SUM(CASE WHEN `action` = 'auth_failed' THEN 1 ELSE 0 END) AS BIGINT),
  CAST(SUM(CASE WHEN `action` = 'auth_failed' THEN 1 ELSE 0 END) AS DOUBLE)
    / NULLIF(CAST(SUM(CASE WHEN `action` IN ('auth_failed', 'auth_success') THEN 1 ELSE 0 END) AS DOUBLE), 0.0),
  SUM(COALESCE(`features`['totlen_fwd_pkts'], 0.0)),
  CAST(SUM(CASE WHEN `http`.`status` BETWEEN 400 AND 499 THEN 1 ELSE 0 END) AS BIGINT),
  CAST(SUM(CASE WHEN `http`.`status` >= 500 THEN 1 ELSE 0 END) AS BIGINT)
FROM TABLE(HOP(TABLE events, DESCRIPTOR(`rowtime`), INTERVAL '10' SECOND, INTERVAL '60' SECOND))
GROUP BY `src_ip`, window_start, window_end
""")

    # --- EF-08 / EF-09 / EF-11 : classifieur + autoencodeur sur chaque flux
    t_env.create_temporary_view("ml_detections", t_env.sql_query("""
SELECT
  e.`event_id`, e.`timestamp`, e.`ts_ms`, e.`source`, e.`src_ip`, e.`dst_ip`, e.`dst_port`,
  e.`label`, e.`proctime`,
  T.alert_id, T.severity, T.alert_type, T.detector, T.score, T.technique, T.technique_name,
  T.cls, T.prob, T.ae_error,
  e.`ts_ms` / 60000 AS `minute`
FROM events AS e,
  LATERAL TABLE(ml_detect(e.`event_id`, e.`features`))
    AS T(alert_id, severity, alert_type, detector, score, technique, technique_name, cls, prob, ae_error)
WHERE e.`source` IN ('netflow', 'replay')
"""))

    # Une alerte par (IP, type, détecteur, gravité, minute) : le classifieur juge chaque
    # flux, et un scan ou un DoS en produit des milliers (29 505 alertes pour 60 000
    # flux au test de charge). On garde la PREMIÈRE détection, émise tout de suite
    # (déduplication Flink sur le temps de traitement : flux en ajout seul, latence
    # inchangée). Les flux suivants restent visibles dans Elasticsearch (events-*).
    statements.add_insert_sql(f"""
INSERT INTO alerts_out
SELECT
  alert_id,
  {NOW_ISO},
  `ts_ms`,
  severity,
  alert_type,
  detector,
  `src_ip`,
  `dst_ip`,
  score,
  ROW(technique, technique_name),
  ARRAY[`event_id`],
  'new',
  `timestamp`,
  MAP['class', cls,
      'probability', CAST(prob AS STRING),
      'ae_error', CAST(ae_error AS STRING),
      'source', `source`,
      'dst_port', COALESCE(CAST(`dst_port` AS STRING), ''),
      'label', COALESCE(`label`, ''),
      'aggregation', '{ML_DEDUP_LABEL}']
FROM (
  SELECT *,
    ROW_NUMBER() OVER (
      PARTITION BY `src_ip`, alert_type, detector, severity, `minute`
      ORDER BY `proctime` ASC) AS rn
  FROM ml_detections
)
WHERE rn = 1
""")

    statements.execute()


if __name__ == "__main__":
    main()
