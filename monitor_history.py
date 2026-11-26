"""Durable external probe history. Store outside the public web directory."""
import sqlite3
from contextlib import closing
from pathlib import Path


def connect(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.executescript('''
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS measurements (
            id INTEGER PRIMARY KEY, component TEXT NOT NULL, measured_at TEXT NOT NULL,
            status TEXT NOT NULL, latency_ms REAL
        );
        CREATE INDEX IF NOT EXISTS measurements_time ON measurements(component, measured_at);
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY, component TEXT NOT NULL, started_at TEXT NOT NULL, ended_at TEXT
        );
        CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident ON incidents(component) WHERE ended_at IS NULL;
    ''')
    return db


def record_run(path, report):
    with closing(connect(path)) as db, db:
        for name, state in report['components'].items():
            status = state['status']
            db.execute('INSERT INTO measurements(component, measured_at, status, latency_ms) VALUES (?, ?, ?, ?)',
                       (name, report['checked_at'], status, state.get('latency_ms')))
            if status == 'incident':
                db.execute('INSERT OR IGNORE INTO incidents(component, started_at) VALUES (?, ?)',
                           (name, report['checked_at']))
            elif status == 'operational':
                db.execute('UPDATE incidents SET ended_at=? WHERE component=? AND ended_at IS NULL',
                           (report['checked_at'], name))


def read_incidents(path, limit=100):
    with closing(connect(path)) as db:
        return [dict(row) for row in db.execute(
            'SELECT component, started_at, ended_at FROM incidents ORDER BY id DESC LIMIT ?', (limit,))]
