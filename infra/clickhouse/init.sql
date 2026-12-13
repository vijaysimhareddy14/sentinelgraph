CREATE TABLE IF NOT EXISTS events (
  event_id String, time DateTime64(3, 'UTC'), source LowCardinality(String), source_host LowCardinality(String),
  class_name LowCardinality(String), activity LowCardinality(String), user Nullable(String), src_ip Nullable(String),
  src_host Nullable(String), dst_ip Nullable(String), dst_host Nullable(String), dst_port Nullable(UInt16),
  process Nullable(String), parent_process Nullable(String), command_line Nullable(String), api Nullable(String),
  bytes_out Nullable(UInt64), status Nullable(String), user_agent Nullable(String), raw_message Nullable(String),
  labels String
) ENGINE = MergeTree PARTITION BY toYYYYMMDD(time) ORDER BY (source_host, time) TTL toDateTime(time) + INTERVAL 90 DAY;

-- the agent only ever reads this view (no labels) through a read-only user
CREATE VIEW IF NOT EXISTS events_v AS SELECT * EXCEPT labels FROM events;
CREATE USER IF NOT EXISTS agent_ro IDENTIFIED BY 'change-me' SETTINGS readonly = 1, max_result_rows = 200, max_execution_time = 10;
GRANT SELECT ON default.events_v TO agent_ro;
