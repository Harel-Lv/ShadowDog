CREATE TABLE profiles (id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL UNIQUE, name TEXT NOT NULL);
--> statement-breakpoint
CREATE TABLE tickets (id TEXT PRIMARY KEY, profile_id TEXT NOT NULL REFERENCES profiles(id), seed INTEGER NOT NULL, started_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
--> statement-breakpoint
CREATE TABLE runs (id TEXT PRIMARY KEY REFERENCES tickets(id), profile_id TEXT NOT NULL REFERENCES profiles(id), score INTEGER NOT NULL, completed_at INTEGER NOT NULL, rules TEXT NOT NULL);
--> statement-breakpoint
CREATE INDEX runs_ranking ON runs(rules, completed_at, profile_id, score);
--> statement-breakpoint
CREATE TABLE rate_limits (id TEXT PRIMARY KEY, bucket INTEGER NOT NULL, hits INTEGER NOT NULL);
