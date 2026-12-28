from contextlib import contextmanager
from datetime import datetime, timezone
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[1] / "data" / "tasks.db"


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def format_utc(dt: datetime) -> str:
    """Format a datetime as a canonical ISO-8601 UTC string with microseconds."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc(value: str | None) -> datetime | None:
    """Parse an ISO-8601 or SQLite CURRENT_TIMESTAMP value into UTC datetime.

    Returns None for missing, empty, or malformed values so callers fail closed.
    """
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@contextmanager
def get_connection(db_path: Path | None = None):
    """Yield a SQLite connection configured for foreign keys and lock timeouts.

    Always rolls back uncommitted work on error and closes the connection on exit.
    """
    target_path = Path(db_path) if db_path is not None else DB_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    try:
        yield conn
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def initialize_database(db_path: Path | None = None):
    with get_connection(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS challenges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_uid TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                sha256 TEXT NOT NULL UNIQUE,
                file_size INTEGER NOT NULL,
                detected_type TEXT NOT NULL,
                category TEXT,
                status TEXT NOT NULL DEFAULT 'registered',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                workspace_path TEXT,
                error TEXT
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_challenges_status
            ON challenges(status, id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_challenges_sha256
            ON challenges(sha256)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS challenge_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER NOT NULL,
                relative_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                detected_type TEXT NOT NULL,
                FOREIGN KEY(challenge_id) REFERENCES challenges(id),
                UNIQUE(challenge_id, relative_path)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_challenge_files_challenge_id
            ON challenge_files(challenge_id, id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS challenge_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER NOT NULL,
                event TEXT NOT NULL,
                details TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(challenge_id) REFERENCES challenges(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_challenge_events_challenge_id
            ON challenge_events(challenge_id, id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                operation TEXT,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                worker_id TEXT,
                started_at DATETIME,
                finished_at DATETIME,
                result TEXT,
                error TEXT,
                lease_expires_at DATETIME,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                challenge_id INTEGER REFERENCES challenges(id),
                target_relative_path TEXT,
                min_string_length INTEGER
            )
        """)

        existing = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(tasks)")
        }

        # Safe, backward-compatible column additions for existing databases.
        # Includes `operation` to match existing tasks.db schema on fresh DBs.
        migrations = {
            "operation": "TEXT",
            "worker_id": "TEXT",
            "started_at": "DATETIME",
            "finished_at": "DATETIME",
            "result": "TEXT",
            "error": "TEXT",
            "lease_expires_at": "DATETIME",
            "attempt_count": "INTEGER NOT NULL DEFAULT 0",
            "challenge_id": "INTEGER REFERENCES challenges(id)",
            "target_relative_path": "TEXT",
            "min_string_length": "INTEGER",
        }

        for column, definition in migrations.items():
            if column not in existing:
                conn.execute(
                    f"ALTER TABLE tasks ADD COLUMN {column} {definition}"
                )

        conn.execute(
            "UPDATE tasks SET attempt_count = 0 WHERE attempt_count IS NULL"
        )

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_tasks_status
            ON tasks(status, id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_tasks_lease_expiry
            ON tasks(status, lease_expires_at)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_tasks_challenge_id
            ON tasks(challenge_id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS task_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                event TEXT NOT NULL,
                details TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(task_id) REFERENCES tasks(id)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS analysis_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id INTEGER NOT NULL,
                task_id INTEGER,
                operation TEXT NOT NULL,
                target_relative_path TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                summary_json TEXT,
                started_at DATETIME,
                finished_at DATETIME,
                error TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(challenge_id) REFERENCES challenges(id),
                FOREIGN KEY(task_id) REFERENCES tasks(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_analysis_runs_challenge_id
            ON analysis_runs(challenge_id, id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_analysis_runs_task_id
            ON analysis_runs(task_id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS analysis_artifacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_id INTEGER NOT NULL,
                artifact_type TEXT NOT NULL,
                relative_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(analysis_id) REFERENCES analysis_runs(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_analysis_artifacts_analysis_id
            ON analysis_artifacts(analysis_id, id)
        """)

        # ------------------------------------------------------------------
        # Milestone 5: Lab Infrastructure & Authorized Research Foundation
        # ------------------------------------------------------------------
        conn.execute("""
            CREATE TABLE IF NOT EXISTS labs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                lab_uid TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                description TEXT,
                environment_type TEXT NOT NULL,
                network_identifier TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_labs_status
            ON labs(status, id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS lab_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                lab_id INTEGER NOT NULL,
                target_uid TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                software_name TEXT,
                software_version TEXT,
                target_type TEXT NOT NULL,
                host_identifier TEXT NOT NULL,
                port INTEGER,
                protocol TEXT,
                environment TEXT NOT NULL,
                authorization_notes TEXT,
                service_info TEXT,
                application_type TEXT,
                technology_stack TEXT,
                version_source TEXT,
                version_confidence REAL,
                last_verified_at DATETIME,
                status TEXT NOT NULL DEFAULT 'active',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(lab_id) REFERENCES labs(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_lab_targets_lab_id
            ON lab_targets(lab_id, id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_lab_targets_status
            ON lab_targets(status, id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS lab_scope (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                lab_id INTEGER NOT NULL,
                target_id INTEGER,
                permitted_actions TEXT NOT NULL,
                prohibited_actions TEXT NOT NULL DEFAULT '[]',
                allowed_networks TEXT NOT NULL DEFAULT '[]',
                approval_required INTEGER NOT NULL DEFAULT 1,
                max_requests INTEGER NOT NULL DEFAULT 10,
                requests_used INTEGER NOT NULL DEFAULT 0,
                max_execution_seconds INTEGER NOT NULL DEFAULT 60,
                status TEXT NOT NULL DEFAULT 'active',
                expires_at DATETIME NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(lab_id) REFERENCES labs(id),
                FOREIGN KEY(target_id) REFERENCES lab_targets(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_lab_scope_lab_id
            ON lab_scope(lab_id, id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_lab_scope_target_id
            ON lab_scope(target_id, id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action_uid TEXT NOT NULL UNIQUE,
                lab_id INTEGER NOT NULL,
                target_id INTEGER NOT NULL,
                requested_operation TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                approver TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                decided_at DATETIME,
                expires_at DATETIME,
                FOREIGN KEY(lab_id) REFERENCES labs(id),
                FOREIGN KEY(target_id) REFERENCES lab_targets(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_approvals_lab_target
            ON approvals(lab_id, target_id, requested_operation)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_approvals_status
            ON approvals(status, id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS research_hypotheses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                lab_id INTEGER NOT NULL,
                target_id INTEGER NOT NULL,
                hypothesis_title TEXT NOT NULL,
                vulnerability_category TEXT NOT NULL,
                description TEXT NOT NULL,
                rationale TEXT,
                confidence REAL NOT NULL DEFAULT 0.5,
                status TEXT NOT NULL DEFAULT 'proposed',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(lab_id) REFERENCES labs(id),
                FOREIGN KEY(target_id) REFERENCES lab_targets(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_research_hypotheses_target_id
            ON research_hypotheses(target_id, id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS research_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                lab_id INTEGER NOT NULL,
                target_id INTEGER NOT NULL,
                hypothesis_id INTEGER,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL NOT NULL DEFAULT 0.5,
                validation_status TEXT NOT NULL DEFAULT 'proposed',
                evidence_reference TEXT,
                reproduction_notes TEXT,
                remediation TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(lab_id) REFERENCES labs(id),
                FOREIGN KEY(target_id) REFERENCES lab_targets(id),
                FOREIGN KEY(hypothesis_id) REFERENCES research_hypotheses(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_research_findings_target_id
            ON research_findings(target_id, id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_research_findings_status
            ON research_findings(validation_status, id)
        """)

        conn.commit()
