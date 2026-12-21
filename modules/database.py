
import sqlite3
import os
import json
from datetime import datetime


class SentinelDatabase:

    def __init__(self, db_path="database/sentinel.db"):
        self.db_path = db_path

        os.makedirs(
            os.path.dirname(self.db_path) or ".",
            exist_ok=True
        )

        self.initialize()

    def connect(self):
        return sqlite3.connect(self.db_path)

    def initialize(self):

        with self.connect() as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    event TEXT,
                    severity TEXT,
                    risk_score INTEGER,
                    findings TEXT,
                    status TEXT
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT,
                    description TEXT,
                    severity TEXT,
                    status TEXT,
                    created_at TEXT,
                    updated_at TEXT
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS investigations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    question TEXT,
                    response TEXT,
                    created_at TEXT
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    exposure INTEGER,
                    resilience INTEGER,
                    identity INTEGER,
                    integrity INTEGER,
                    response INTEGER,
                    overall_score INTEGER,
                    created_at TEXT
                )
            """)

    def save_event(self, event):

        with self.connect() as conn:

            conn.execute("""
                INSERT INTO security_events (
                    timestamp,
                    event,
                    severity,
                    risk_score,
                    findings,
                    status
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                event.get("timestamp"),
                event.get("event"),
                event.get("severity"),
                event.get("risk_score"),
                json.dumps(event.get("findings", [])),
                event.get("status")
            ))

    def get_events(self, limit=100):

        with self.connect() as conn:

            cursor = conn.execute("""
                SELECT * FROM security_events
                ORDER BY id DESC
                LIMIT ?
            """, (limit,))

            rows = cursor.fetchall()

        columns = [
            "id",
            "timestamp",
            "event",
            "severity",
            "risk_score",
            "findings",
            "status"
        ]

        results = []

        for row in rows:

            item = dict(zip(columns, row))

            try:
                item["findings"] = json.loads(
                    item["findings"]
                )
            except (TypeError, json.JSONDecodeError):
                item["findings"] = []

            results.append(item)

        return results

    def create_incident(
        self,
        title,
        description,
        severity="MEDIUM"
    ):

        now = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        with self.connect() as conn:

            cursor = conn.execute("""
                INSERT INTO incidents (
                    title,
                    description,
                    severity,
                    status,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                title,
                description,
                severity,
                "OPEN",
                now,
                now
            ))

            return cursor.lastrowid

    def get_incidents(self):

        with self.connect() as conn:

            cursor = conn.execute("""
                SELECT * FROM incidents
                ORDER BY id DESC
            """)

            rows = cursor.fetchall()

        columns = [
            "id",
            "title",
            "description",
            "severity",
            "status",
            "created_at",
            "updated_at"
        ]

        return [
            dict(zip(columns, row))
            for row in rows
        ]

    def update_incident(self, incident_id, status):

        now = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        with self.connect() as conn:

            conn.execute("""
                UPDATE incidents
                SET status = ?, updated_at = ?
                WHERE id = ?
            """, (
                status,
                now,
                incident_id
            ))

    def save_investigation(self, question, response):

        now = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        with self.connect() as conn:

            conn.execute("""
                INSERT INTO investigations (
                    question,
                    response,
                    created_at
                )
                VALUES (?, ?, ?)
            """, (
                question,
                response,
                now
            ))

    def get_investigations(self, limit=50):

        with self.connect() as conn:

            cursor = conn.execute("""
                SELECT * FROM investigations
                ORDER BY id DESC
                LIMIT ?
            """, (limit,))

            return cursor.fetchall()


database = SentinelDatabase()
