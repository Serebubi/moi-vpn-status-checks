CREATE TABLE IF NOT EXISTS measurements (
  component TEXT NOT NULL,
  run_id TEXT NOT NULL,
  checked_at INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('operational','incident','unknown')),
  latency_ms REAL,
  PRIMARY KEY(component, run_id)
);
CREATE INDEX IF NOT EXISTS measurements_by_component_time ON measurements(component, checked_at, run_id);
CREATE INDEX IF NOT EXISTS measurements_by_time ON measurements(checked_at);
CREATE TABLE IF NOT EXISTS latest (
  component TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  checked_at INTEGER NOT NULL,
  status TEXT NOT NULL,
  last_success_at INTEGER
);
CREATE TABLE IF NOT EXISTS incidents (
  component TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  ended_at INTEGER,
  PRIMARY KEY(component, started_at)
);
CREATE UNIQUE INDEX IF NOT EXISTS incidents_open ON incidents(component) WHERE ended_at IS NULL;
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY,
  component TEXT NOT NULL,
  incident_started_at INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('open','recovery')),
  created_at INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  claimed_at INTEGER,
  UNIQUE(component, incident_started_at, kind)
);

CREATE TRIGGER IF NOT EXISTS measurement_insert AFTER INSERT ON measurements BEGIN
  -- Historical arrivals are reconciled within the same SQLite transaction.
  DELETE FROM incidents
   WHERE component=NEW.component AND EXISTS (
     SELECT 1 FROM latest WHERE component=NEW.component AND
       (checked_at > NEW.checked_at OR (checked_at=NEW.checked_at AND run_id>NEW.run_id))
   );
  INSERT INTO incidents(component,started_at,ended_at)
  SELECT component,checked_at,ended_at FROM (
    SELECT component,checked_at,status,
           LEAD(checked_at) OVER (PARTITION BY component ORDER BY checked_at,run_id) AS ended_at
    FROM (
      SELECT component,checked_at,run_id,status,previous FROM (
        SELECT component,checked_at,run_id,status,
               LAG(status,1,'operational') OVER (PARTITION BY component ORDER BY checked_at,run_id) AS previous
        FROM measurements WHERE component=NEW.component AND status!='unknown'
      ) WHERE status!=previous
    )
  ) WHERE status='incident' AND EXISTS (
    SELECT 1 FROM latest WHERE component=NEW.component AND
      (checked_at > NEW.checked_at OR (checked_at=NEW.checked_at AND run_id>NEW.run_id))
  );
  INSERT OR IGNORE INTO notifications(component,incident_started_at,kind,created_at)
    SELECT NEW.component,NEW.checked_at,'open',NEW.checked_at
     WHERE NEW.status='incident' AND NOT EXISTS (SELECT 1 FROM incidents WHERE component=NEW.component AND ended_at IS NULL)
       AND NOT EXISTS (SELECT 1 FROM latest WHERE component=NEW.component AND
                       (checked_at > NEW.checked_at OR (checked_at=NEW.checked_at AND run_id>=NEW.run_id)));
  INSERT OR IGNORE INTO incidents(component,started_at)
    SELECT NEW.component,NEW.checked_at
     WHERE NEW.status='incident' AND NOT EXISTS (SELECT 1 FROM incidents WHERE component=NEW.component AND ended_at IS NULL)
       AND NOT EXISTS (SELECT 1 FROM latest WHERE component=NEW.component AND
                       (checked_at > NEW.checked_at OR (checked_at=NEW.checked_at AND run_id>=NEW.run_id)));
  INSERT OR IGNORE INTO notifications(component,incident_started_at,kind,created_at)
    SELECT component,started_at,'recovery',NEW.checked_at FROM incidents
     WHERE component=NEW.component AND ended_at IS NULL AND NEW.status='operational'
       AND NOT EXISTS (SELECT 1 FROM latest WHERE component=NEW.component AND
                       (checked_at > NEW.checked_at OR (checked_at=NEW.checked_at AND run_id>=NEW.run_id)));
  UPDATE incidents SET ended_at=NEW.checked_at
   WHERE component=NEW.component AND ended_at IS NULL AND NEW.status='operational'
     AND NOT EXISTS (SELECT 1 FROM latest WHERE component=NEW.component AND
                     (checked_at > NEW.checked_at OR (checked_at=NEW.checked_at AND run_id>=NEW.run_id)));
  INSERT INTO latest(component,run_id,checked_at,status,last_success_at)
    VALUES(NEW.component,NEW.run_id,NEW.checked_at,NEW.status,
           CASE WHEN NEW.status='operational' THEN NEW.checked_at ELSE NULL END)
  ON CONFLICT(component) DO UPDATE SET
    run_id=excluded.run_id,checked_at=excluded.checked_at,status=excluded.status,
    last_success_at=CASE WHEN excluded.status='operational' THEN excluded.checked_at ELSE latest.last_success_at END
  WHERE excluded.checked_at>latest.checked_at OR
       (excluded.checked_at=latest.checked_at AND excluded.run_id>latest.run_id);
  UPDATE latest SET last_success_at=NEW.checked_at
   WHERE component=NEW.component AND NEW.status='operational'
     AND (last_success_at IS NULL OR NEW.checked_at>last_success_at);
END;
