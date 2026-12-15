CREATE TABLE IF NOT EXISTS relay_frames (
  channel TEXT PRIMARY KEY,
  frame TEXT NOT NULL,
  updated INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS relay_expiry ON relay_frames(updated);
