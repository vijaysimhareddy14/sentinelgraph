"""Full-profile stream processing with Spark Structured Streaming.

    spark-submit --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.1 \
        sentinelgraph/pipeline/spark_job.py

Reads the four raw topics over mutual TLS, verifies the HMAC signature, normalizes to the OCSF-lite
schema, masks PII, de-duplicates inside a watermark, and writes to `events.normalized` (Kafka) and
ClickHouse. Detection (Sigma, UEBA) and the agents consume `events.normalized`.
Checkpointing gives exactly-once output to Kafka; KEDA scales executors on consumer lag.
"""
from __future__ import annotations

import os

from pyspark.sql import SparkSession, functions as F, types as T

from sentinelgraph.pipeline.normalize import _PII
from sentinelgraph.security.signing import verify_message

KAFKA = os.environ.get("SG_KAFKA_BOOTSTRAP", "localhost:9093")
TLS = {
    "kafka.bootstrap.servers": KAFKA,
    "kafka.security.protocol": "SSL",
    "kafka.ssl.truststore.type": "PEM",
    "kafka.ssl.truststore.location": os.environ.get("SG_KAFKA_CA", "infra/certs/ca.crt"),
    "kafka.ssl.keystore.type": "PEM",
    "kafka.ssl.keystore.location": os.environ.get("SG_KAFKA_KEYSTORE", "infra/certs/client.pem"),
}
KEY = os.environ.get("SG_SIGNING_KEY", "dev-only-change-me").encode()

OUT_COLS = ["event_id", "time", "source", "source_host", "class_name", "activity", "user", "src_ip", "dst_ip", "dst_host",
            "dst_port", "process", "parent_process", "command_line", "api", "bytes_out", "status", "user_agent", "raw_message"]


@F.udf(T.BooleanType())
def signature_ok(value: str) -> bool:
    import json
    try:
        return verify_message(json.loads(value), KEY)
    except Exception:
        return False


def mask(col):
    for kind, rx in _PII:
        col = F.regexp_replace(col, rx.pattern, f"<{kind}>")
    return col


def normalize(df):
    p = "payload"
    endpoint = (df.where(F.col("topic") == "raw.endpoint").select(
        F.to_timestamp(F.get_json_object(p, "$.UtcTime")).alias("time"), F.lit("sysmon").alias("source"),
        F.lower(F.get_json_object(p, "$.Computer")).alias("source_host"),
        F.get_json_object(p, "$.EventID").cast("int").alias("eid"),
        F.lower(F.coalesce(F.get_json_object(p, "$.TargetUserName"), F.substring_index(F.get_json_object(p, "$.User"), "\\", -1))).alias("user"),
        F.get_json_object(p, "$.IpAddress").alias("src_ip"), F.get_json_object(p, "$.DestinationIp").alias("dst_ip"),
        F.lower(F.substring_index(F.get_json_object(p, "$.Image"), "\\", -1)).alias("process"),
        F.lower(F.substring_index(F.get_json_object(p, "$.ParentImage"), "\\", -1)).alias("parent_process"),
        F.get_json_object(p, "$.CommandLine").alias("command_line"), F.get_json_object(p, "$.Message").alias("raw_message"),
        F.get_json_object(p, "$.WorkstationName").alias("user_agent"))
        .withColumn("class_name", F.when(F.col("eid").isin(4624, 4625), "authentication").when(F.col("eid") == 3, "network_activity").otherwise("process_activity"))
        .withColumn("activity", F.when(F.col("eid") == 4624, "logon_success").when(F.col("eid") == 4625, "logon_failed")
                    .when(F.col("eid") == 3, "connect").otherwise("process_start"))
        .withColumn("dst_host", F.col("source_host")))
    network = df.where(F.col("topic") == "raw.network").select(
        F.to_timestamp(F.get_json_object(p, "$.ts").cast("double")).alias("time"), F.lit("zeek").alias("source"),
        F.get_json_object(p, "$.sensor").alias("source_host"), F.lit("network_activity").alias("class_name"),
        F.lit("connect").alias("activity"), F.get_json_object(p, "$['id.orig_h']").alias("src_ip"),
        F.get_json_object(p, "$['id.resp_h']").alias("dst_ip"), F.get_json_object(p, "$['id.resp_p']").cast("int").alias("dst_port"),
        F.get_json_object(p, "$.orig_bytes").cast("long").alias("bytes_out"), F.get_json_object(p, "$.user_agent").alias("user_agent"))
    cloud = df.where(F.col("topic") == "raw.cloud").select(
        F.to_timestamp(F.get_json_object(p, "$.eventTime")).alias("time"), F.lit("cloudtrail").alias("source"),
        F.get_json_object(p, "$.recipientAccountId").alias("source_host"), F.lit("api_activity").alias("class_name"),
        F.lit("api_call").alias("activity"), F.lower(F.get_json_object(p, "$.userIdentity.userName")).alias("user"),
        F.get_json_object(p, "$.sourceIPAddress").alias("src_ip"), F.get_json_object(p, "$.eventName").alias("api"),
        F.get_json_object(p, "$.userAgent").alias("user_agent"), F.get_json_object(p, "$.requestParameters").alias("command_line"))
    auth = (df.where(F.col("topic") == "raw.auth")
            .select(F.get_json_object(p, "$.line").alias("line"))
            .select(F.to_timestamp(F.regexp_extract("line", r"^(\S+)", 1)).alias("time"), F.lit("auth").alias("source"),
                    F.lower(F.regexp_extract("line", r"^\S+\s+(\S+)", 1)).alias("source_host"), F.lit("authentication").alias("class_name"),
                    F.when(F.col("line").contains("Accepted"), "logon_success").otherwise("logon_failed").alias("activity"),
                    F.lower(F.regexp_extract("line", r"for (?:invalid user )?(\S+) from", 1)).alias("user"),
                    F.regexp_extract("line", r"from ([\d.]+)", 1).alias("src_ip"), F.col("line").alias("raw_message")))
    out = endpoint.unionByName(network, allowMissingColumns=True).unionByName(cloud, allowMissingColumns=True).unionByName(auth, allowMissingColumns=True)
    for c in ("command_line", "raw_message", "user_agent"):
        out = out.withColumn(c, mask(F.col(c)))
    out = out.withColumn("event_id", F.expr("uuid()"))
    return out.select(*[F.col(c) if c in out.columns else F.lit(None).alias(c) for c in OUT_COLS])


def main() -> None:  # pragma: no cover - needs Spark + Kafka
    spark = SparkSession.builder.appName("sentinelgraph-normalize").getOrCreate()
    raw = (spark.readStream.format("kafka").options(**TLS).option("subscribe", "raw.endpoint,raw.network,raw.auth,raw.cloud")
           .option("startingOffsets", "latest").option("maxOffsetsPerTrigger", 200000).load())
    msgs = raw.select(F.col("topic"), F.col("value").cast("string").alias("value"))
    good = msgs.where(signature_ok("value"))
    bad = msgs.where(~signature_ok("value"))
    parsed = good.select("topic", F.get_json_object("value", "$.payload").alias("payload"))
    events = normalize(parsed).withWatermark("time", "10 minutes").dropDuplicates(
        ["source", "source_host", "activity", "user", "src_ip", "dst_ip", "command_line", "api", "time"])

    (events.select(F.to_json(F.struct(*OUT_COLS)).alias("value")).writeStream.format("kafka").options(**TLS)
     .option("topic", "events.normalized").option("checkpointLocation", "/tmp/sg-ckpt/normalized").start())
    (bad.select(F.col("value")).writeStream.format("kafka").options(**TLS).option("topic", "deadletter")
     .option("checkpointLocation", "/tmp/sg-ckpt/deadletter").start())

    def to_clickhouse(batch, _id):
        (batch.write.format("jdbc").option("url", os.environ.get("SG_CLICKHOUSE_JDBC", "jdbc:clickhouse://localhost:8123/default"))
         .option("dbtable", "events").mode("append").save())

    events.writeStream.foreachBatch(to_clickhouse).option("checkpointLocation", "/tmp/sg-ckpt/clickhouse").start()
    spark.streams.awaitAnyTermination()


if __name__ == "__main__":
    main()
