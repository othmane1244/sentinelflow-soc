"""Job Flink 1 — normalisation (ETL en flux).

raw-ssh, raw-web, raw-netflow  ->  events-normalized  (+ dead-letter)

* Une seule table source lit les 3 topics ; les colonnes de métadonnées
  ``topic``, ``partition`` et ``offset`` donnent la source et un event_id
  déterministe (uuid5 de topic:partition:offset).
* L'analyse est faite par une fonction table Python (cyberstream_common.parsers),
  testée hors Flink. Elle n'émet jamais d'exception : un message illisible
  part dans dead-letter et le job continue (EF-06, test T8).
* Sortie clé = IP source : tous les événements d'une IP arrivent dans la même
  partition de events-normalized, ce qui garde leur ordre pour les jobs 2 et 3.
"""
from pyflink.table import DataTypes
from pyflink.table.udf import TableFunction, udtf

from cs_flink import create_table_env, sink_options, source_options


class Normalize(TableFunction):
    def eval(self, topic, partition, offset, line):
        from cyberstream_common.parsers import normalize_record

        kind, key, payload = normalize_record(topic, partition, offset, line)
        if kind != "skip":
            yield kind, key, payload


def main() -> None:
    t_env = create_table_env("cyberstream-1-normalize")
    t_env.create_temporary_function(
        "parse_raw",
        udtf(Normalize(), result_types=[DataTypes.STRING(), DataTypes.STRING(), DataTypes.STRING()]),
    )

    t_env.execute_sql(f"""
CREATE TABLE raw_in (
  `line`      STRING,
  `topic`     STRING METADATA VIRTUAL,
  `partition` INT    METADATA VIRTUAL,
  `offset`    BIGINT METADATA VIRTUAL
) {source_options('raw-ssh;raw-web;raw-netflow', 'cs-normalize', value_format='raw')}
""")
    t_env.execute_sql(f"""
CREATE TABLE events_out (`src_ip` STRING, `payload` STRING)
{sink_options('events-normalized', 'src_ip', value_format='raw', fields_include='EXCEPT_KEY', txn_prefix='cs-norm')}
""")
    t_env.execute_sql(f"""
CREATE TABLE dead_letter_out (`k` STRING, `payload` STRING)
{sink_options('dead-letter', 'k', value_format='raw', fields_include='EXCEPT_KEY', txn_prefix='cs-norm')}
""")
    t_env.execute_sql("""
CREATE TEMPORARY VIEW parsed AS
SELECT T.kind, T.k, T.payload
FROM raw_in, LATERAL TABLE(parse_raw(`topic`, `partition`, `offset`, `line`)) AS T(kind, k, payload)
""")

    statements = t_env.create_statement_set()
    statements.add_insert_sql("INSERT INTO events_out SELECT k, payload FROM parsed WHERE kind = 'ok'")
    statements.add_insert_sql("INSERT INTO dead_letter_out SELECT k, payload FROM parsed WHERE kind = 'dlq'")
    statements.execute()


if __name__ == "__main__":
    main()
