"""Job Flink 3 — corrélation d'événements (CEP), règles R1 à R6 (EF-10).

events-normalized (+ alerts pour R4)  ->  alerts

PyFlink n'expose pas la bibliothèque CEP de l'API DataStream : les séquences
sont écrites en Flink SQL avec MATCH_RECOGNIZE (R1, R2, R4), les seuils sur
fenêtre avec des agrégations HOP (R3, R6) et R5 est un simple filtre sur la
signature posée par le job de normalisation. Aucune fonction Python ici :
tout le job tourne dans la JVM.

Identifiants déterministes : MD5(règle | IP | début du motif). Une reprise
après panne réémet les mêmes identifiants, que l'API et Elasticsearch
dédoublonnent.
"""
import os

from cs_flink import (NOW_ISO, alerts_sink_ddl, alerts_source_ddl, create_table_env, env_int,
                      events_source_ddl)

R1_FAILED = env_int("R1_FAILED", 20)          # échecs SSH en 60 s
R1B_FAILED = env_int("R1B_FAILED", 3)         # échecs SSH en 30 s (corrélation seulement)
R2_FAILED = env_int("R2_FAILED", 20)          # échecs puis succès en 5 min
R3_PORTS = env_int("R3_PORTS", 50)            # ports distincts en 30 s
R6_REQUESTS = env_int("R6_REQUESTS", 1000)    # requêtes en 10 s
R4_ML_MIN_SCORE = float(os.getenv("R4_ML_MIN_SCORE", "0.9"))  # scan ML admis dans R4
R4_DEDUP_MS = env_int("R4_DEDUP_MIN", 10) * 60 * 1000       # une R4 par IP et par tranche
ALERT_WATERMARK_DELAY_S = env_int("ALERT_WATERMARK_DELAY_S", 10)


RULES = {
    # ------------------------------------------------------------------ R1
    "R1": f"""
INSERT INTO alerts_out
SELECT
  MD5(CONCAT('R1|', src_ip, '|', CAST(first_ms AS STRING))),
  {NOW_ISO}, last_ms, 'high', 'BruteForce', 'cep', src_ip, dst_ip,
  CAST(failures AS DOUBLE),
  ROW('T1110', 'Brute Force'),
  ARRAY[first_id, last_id], 'new', first_time,
  MAP['rule', 'R1', 'failures', CAST(failures AS STRING), 'user', COALESCE(usr, '')]
FROM ssh_events
MATCH_RECOGNIZE (
  PARTITION BY src_ip
  ORDER BY `rowtime`
  MEASURES
    FIRST(F.ts_ms) AS first_ms, LAST(F.ts_ms) AS last_ms, COUNT(F.event_id) AS failures,
    FIRST(F.event_id) AS first_id, LAST(F.event_id) AS last_id,
    LAST(F.dst_ip) AS dst_ip, LAST(F.`user`) AS usr, FIRST(F.`timestamp`) AS first_time
  ONE ROW PER MATCH
  AFTER MATCH SKIP PAST LAST ROW
  PATTERN (F{{{R1_FAILED}}}) WITHIN INTERVAL '60' SECOND
  DEFINE F AS F.action = 'auth_failed'
)
""",
    # ------------------------------------------------------------------ R2
    "R2": f"""
INSERT INTO alerts_out
SELECT
  MD5(CONCAT('R2|', src_ip, '|', CAST(first_ms AS STRING))),
  {NOW_ISO}, success_ms, 'critical', 'AccountCompromise', 'cep', src_ip, dst_ip,
  CAST(failures AS DOUBLE),
  ROW('T1078', 'Valid Accounts (après T1110 Brute Force)'),
  ARRAY[first_id, success_id], 'new', first_time,
  MAP['rule', 'R2', 'failures', CAST(failures AS STRING), 'user', COALESCE(usr, '')]
FROM ssh_events
MATCH_RECOGNIZE (
  PARTITION BY src_ip
  ORDER BY `rowtime`
  MEASURES
    FIRST(F.ts_ms) AS first_ms, S.ts_ms AS success_ms, COUNT(F.event_id) AS failures,
    FIRST(F.event_id) AS first_id, S.event_id AS success_id,
    S.dst_ip AS dst_ip, S.`user` AS usr, FIRST(F.`timestamp`) AS first_time
  ONE ROW PER MATCH
  AFTER MATCH SKIP PAST LAST ROW
  PATTERN (F{{{R2_FAILED},}} S) WITHIN INTERVAL '5' MINUTE
  DEFINE
    F AS F.action = 'auth_failed',
    S AS S.action = 'auth_success'
)
""",
    # ------------------------------------------------------------------ R3
    "R3": f"""
INSERT INTO alerts_out
SELECT
  MD5(CONCAT('R3|', src_ip, '|', CAST(window_start AS STRING))),
  {NOW_ISO}, last_ms, 'medium', 'PortScan', 'cep', src_ip, dst_ip,
  CAST(ports AS DOUBLE),
  ROW('T1046', 'Network Service Discovery'),
  ARRAY[first_id, last_id], 'new', first_time,
  MAP['rule', 'R3', 'distinct_ports', CAST(ports AS STRING), 'window_start', CAST(window_start AS STRING)]
FROM (
  SELECT src_ip, window_start,
         COUNT(DISTINCT dst_port) AS ports, MAX(ts_ms) AS last_ms, MAX(dst_ip) AS dst_ip,
         MIN(event_id) AS first_id, MAX(event_id) AS last_id, MIN(`timestamp`) AS first_time
  FROM TABLE(HOP(TABLE flow_events, DESCRIPTOR(`rowtime`), INTERVAL '5' SECOND, INTERVAL '30' SECOND))
  GROUP BY src_ip, window_start, window_end
)
WHERE ports >= {R3_PORTS}
""",
    # ------------------------------------------------------------------ R4
    "R4": f"""
INSERT INTO alerts_out
SELECT
  MD5(CONCAT('R4|', src_ip, '|', CAST(web_ms / {R4_DEDUP_MS} AS STRING))),
  {NOW_ISO}, web_ms, 'critical', 'ScanThenExploit', 'cep', src_ip, dst_ip,
  1.0,
  ROW('T1046>T1190', 'Network Service Discovery puis Exploit Public-Facing Application'),
  ARRAY[scan_id, web_id], 'new', scan_time,
  MAP['rule', 'R4', 'scan_alert', scan_id, 'web_alert', web_id, 'scan_detector', scan_detector,
      'scan_score', CAST(scan_score AS STRING)]
FROM (
  SELECT *,
    -- Une seule R4 par IP et par tranche de 10 min : pendant un scan long, R3 se
    -- redéclenche toutes les 5 s et chaque paire (R3, R5) formait sinon une R4 de plus.
    ROW_NUMBER() OVER (PARTITION BY src_ip, bucket ORDER BY ptime ASC) AS rn
  FROM (
  SELECT *, web_ms / {R4_DEDUP_MS} AS bucket
  FROM r4_input
  MATCH_RECOGNIZE (
    PARTITION BY src_ip
    -- Temps de traitement : en temps-événement, le motif n'est émis que lorsqu'une
    -- alerte postérieure fait avancer le watermark du topic alerts (attente sans
    -- borne quand le SOC est calme ; constaté au test d'intégration).
    ORDER BY `proctime`
    MEASURES
      P.alert_id AS scan_id, W.alert_id AS web_id, W.ts_ms AS web_ms,
      W.dst_ip AS dst_ip, P.event_time AS scan_time, P.detector AS scan_detector,
      P.score AS scan_score, MATCH_PROCTIME() AS ptime
    ONE ROW PER MATCH
    AFTER MATCH SKIP PAST LAST ROW
    PATTERN (P X*? W) WITHIN INTERVAL '10' MINUTE
    DEFINE
      -- Une alerte critique ne doit pas reposer sur une erreur de classification :
      -- l'exploitation doit venir d'une signature (R5, détecteur cep) et le scan
      -- d'une règle (R3) ou d'une prédiction ML très sûre.
      P AS P.`type` = 'PortScan' AND (P.`detector` = 'cep' OR P.`score` >= {R4_ML_MIN_SCORE}),
      W AS W.`type` = 'WebAttack' AND W.`detector` = 'cep'
  )
  )
)
WHERE rn = 1
""",
    # ------------------------------------------------------------------ R1b
    # Échecs SSH sous le seuil de R1 : alerte « low » AuthFailures, au plus une par IP et
    # par tranche de 30 s. Seule, elle ne fait pas d'incident ; l'API la corrèle par compte
    # visé et par cible pour voir une force brute DISTRIBUÉE (P1.2).
    "R1b": f"""
INSERT INTO alerts_out
SELECT
  MD5(CONCAT('R1b|', src_ip, '|', CAST(window_start AS STRING))),
  {NOW_ISO}, last_ms, 'low', 'AuthFailures', 'cep', src_ip, dst_ip,
  CAST(failures AS DOUBLE),
  ROW('T1110', 'Brute Force'),
  ARRAY[first_id, last_id], 'new', first_time,
  MAP['rule', 'R1b', 'failures', CAST(failures AS STRING), 'user', COALESCE(usr, ''),
      'window_start', CAST(window_start AS STRING)]
FROM (
  SELECT src_ip, window_start,
         COUNT(*) AS failures, MAX(ts_ms) AS last_ms, MAX(dst_ip) AS dst_ip, MAX(`user`) AS usr,
         MIN(event_id) AS first_id, MAX(event_id) AS last_id, MIN(`timestamp`) AS first_time
  FROM TABLE(TUMBLE(TABLE ssh_events, DESCRIPTOR(`rowtime`), INTERVAL '30' SECOND))
  WHERE `action` = 'auth_failed'
  GROUP BY src_ip, window_start, window_end
)
WHERE failures >= {R1B_FAILED}
""",
    # ------------------------------------------------------------------ R5
    "R5": f"""
INSERT INTO alerts_out
SELECT
  MD5(CONCAT('R5|', event_id)),
  {NOW_ISO}, ts_ms, 'high', 'WebAttack', 'cep', src_ip, dst_ip,
  1.0,
  ROW('T1190', 'Exploit Public-Facing Application'),
  ARRAY[event_id], 'new', `timestamp`,
  MAP['rule', 'R5', 'signature', `http`.`signature`, 'path', COALESCE(`http`.`path`, ''),
      'status', COALESCE(CAST(`http`.`status` AS STRING), '')]
FROM events
WHERE `source` = 'web' AND `http`.`signature` IN ('SQLi', 'XSS', 'Traversal', 'CmdInjection')
""",
    # ------------------------------------------------------------------ R6
    "R6": f"""
INSERT INTO alerts_out
SELECT
  MD5(CONCAT('R6|', src_ip, '|', CAST(window_start AS STRING))),
  {NOW_ISO}, last_ms, 'high', 'DoS', 'cep', src_ip, dst_ip,
  CAST(requests AS DOUBLE),
  ROW('T1498', 'Network Denial of Service'),
  ARRAY[first_id, last_id], 'new', first_time,
  MAP['rule', 'R6', 'requests', CAST(requests AS STRING), 'window_start', CAST(window_start AS STRING)]
FROM (
  SELECT src_ip, window_start,
         COUNT(*) AS requests, MAX(ts_ms) AS last_ms, MAX(dst_ip) AS dst_ip,
         MIN(event_id) AS first_id, MAX(event_id) AS last_id, MIN(`timestamp`) AS first_time
  FROM TABLE(HOP(TABLE web_events, DESCRIPTOR(`rowtime`), INTERVAL '2' SECOND, INTERVAL '10' SECOND))
  GROUP BY src_ip, window_start, window_end
)
WHERE requests > {R6_REQUESTS}
""",
}


def main() -> None:
    t_env = create_table_env("cyberstream-3-cep")
    # État de la déduplication R4 (une clé par IP et par tranche de 10 min). Le TTL dépasse
    # toutes les fenêtres des motifs (WITHIN 10 min au plus) : il ne coupe aucune séquence.
    t_env.get_config().set("table.exec.state.ttl", os.getenv("CEP_STATE_TTL", "20 min"))
    t_env.execute_sql(events_source_ddl("events", "cs-cep"))
    t_env.execute_sql(alerts_source_ddl("alerts_in", "cs-cep-alerts", ALERT_WATERMARK_DELAY_S))
    t_env.execute_sql(alerts_sink_ddl("alerts_out", "cs-cep"))

    # Seule R4 relit le topic alerts. Pas de boucle possible : on n'y laisse entrer que
    # PortScan et WebAttack, et R4 écrit ScanThenExploit, qui ne repasse donc jamais
    # dans le motif (vérifié par tests/integration/test_r4_filter.py, cas 6 et 7).
    t_env.execute_sql("""
CREATE TEMPORARY VIEW r4_input AS
SELECT * FROM alerts_in WHERE `type` IN ('PortScan', 'WebAttack')
""")
    t_env.execute_sql("""
CREATE TEMPORARY VIEW ssh_events AS
SELECT * FROM events WHERE `source` = 'ssh' AND `action` IN ('auth_failed', 'auth_success')
""")
    # R3 ne compte que les ouvertures de connexion. Le flowmeter termine un flux sur son
    # premier FIN, comme CICFlowMeter : la fin de chaque connexion HTTP ouvre un flux du
    # serveur vers le port éphémère du client, et une inondation HTTP faisait du serveur web
    # un « scanner » de centaines de ports (bug n° 24). Ces flux commencent par un ACK
    # (first_pkt_ack = 1). Le rejeu CIC-IDS2017 n'a pas ce marqueur et compte comme avant.
    # Limite : les scans dont les sondes portent ACK (nmap -sA, -sW, -sM) échappent à R3.
    t_env.execute_sql("""
CREATE TEMPORARY VIEW flow_events AS
SELECT * FROM events WHERE `source` IN ('netflow', 'replay') AND dst_port IS NOT NULL
  AND COALESCE(`features`['first_pkt_ack'], 0.0) = 0.0
""")
    # R6 compte les requêtes HTTP : en rejeu x50, un hôte légitime de CIC-IDS2017
    # dépasse vite 1 000 flux / 10 s, ce qui ferait des faux positifs.
    t_env.execute_sql("""
CREATE TEMPORARY VIEW web_events AS
SELECT * FROM events WHERE `source` = 'web'
""")

    statements = t_env.create_statement_set()
    for sql in RULES.values():
        statements.add_insert_sql(sql)
    statements.execute()


if __name__ == "__main__":
    main()
