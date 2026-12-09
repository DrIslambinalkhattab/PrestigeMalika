CREATE TABLE IF NOT EXISTS orders (
  id         TEXT PRIMARY KEY,
  data       TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  server_ts  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_orders_server_ts ON orders(server_ts);
