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

        # ------------------------------------------------------------------
        # Milestone 1 (Factory): Global kill switch & system audit events
        # ------------------------------------------------------------------
        conn.execute("""
            CREATE TABLE IF NOT EXISTS system_control (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                state TEXT NOT NULL DEFAULT 'running',
                reason TEXT,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                operator_id TEXT
            )
        """)

        conn.execute(
            """INSERT OR IGNORE INTO system_control (id, state, reason, operator_id)
               VALUES (1, 'running', NULL, 'system')"""
        )

        conn.execute("""
            CREATE TABLE IF NOT EXISTS system_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event TEXT NOT NULL,
                actor TEXT,
                details TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_system_events_event
            ON system_events(event, id)
        """)

        # ------------------------------------------------------------------
        # Milestone 2: AI Ecosystem Knowledge Index (metadata + links only)
        # ------------------------------------------------------------------
        conn.execute("""
            CREATE TABLE IF NOT EXISTS knowledge_records (
                record_id TEXT PRIMARY KEY,
                record_type TEXT NOT NULL,
                title TEXT NOT NULL,
                relative_path TEXT NOT NULL UNIQUE,
                status TEXT,
                category TEXT,
                tags_json TEXT NOT NULL DEFAULT '[]',
                metadata_json TEXT NOT NULL DEFAULT '{}',
                version INTEGER NOT NULL DEFAULT 1,
                sha256 TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_knowledge_records_type
            ON knowledge_records(record_type, updated_at)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_knowledge_records_category
            ON knowledge_records(category, record_type)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_knowledge_records_status
            ON knowledge_records(status, record_type)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS knowledge_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_record_id TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(source_record_id) REFERENCES knowledge_records(record_id),
                UNIQUE(source_record_id, target_type, target_id, relation)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_knowledge_links_source
            ON knowledge_links(source_record_id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_knowledge_links_target
            ON knowledge_links(target_type, target_id)
        """)

        # ------------------------------------------------------------------
        # Milestone 3: Autonomous AI Agent Orchestration Engine
        # ------------------------------------------------------------------
        conn.execute("""
            CREATE TABLE IF NOT EXISTS agent_definitions (
                agent_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                domain TEXT NOT NULL,
                description TEXT NOT NULL,
                supported_categories_json TEXT NOT NULL DEFAULT '[]',
                allowed_knowledge_types_json TEXT NOT NULL DEFAULT '[]',
                allowed_tools_json TEXT NOT NULL DEFAULT '[]',
                max_iterations INTEGER NOT NULL DEFAULT 10,
                max_duration_seconds INTEGER NOT NULL DEFAULT 600,
                max_tokens INTEGER NOT NULL DEFAULT 16000,
                required_approval_level TEXT NOT NULL DEFAULT 'none',
                provider_config_json TEXT NOT NULL DEFAULT '{}',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS agent_runs (
                run_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                task_id INTEGER,
                challenge_id INTEGER,
                lab_id INTEGER,
                target_id INTEGER,
                scope_id INTEGER,
                objective TEXT NOT NULL,
                input_json TEXT NOT NULL DEFAULT '{}',
                state TEXT NOT NULL DEFAULT 'queued',
                current_iteration INTEGER NOT NULL DEFAULT 0,
                max_iterations INTEGER NOT NULL DEFAULT 10,
                max_duration_seconds INTEGER NOT NULL DEFAULT 600,
                max_tokens INTEGER NOT NULL DEFAULT 16000,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                provider_name TEXT NOT NULL,
                model_name TEXT NOT NULL,
                output_json TEXT,
                error TEXT,
                knowledge_refs_json TEXT NOT NULL DEFAULT '[]',
                artifact_refs_json TEXT NOT NULL DEFAULT '[]',
                approval_id INTEGER,
                started_at DATETIME,
                finished_at DATETIME,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(agent_id) REFERENCES agent_definitions(agent_id),
                FOREIGN KEY(task_id) REFERENCES tasks(id),
                FOREIGN KEY(challenge_id) REFERENCES challenges(id),
                FOREIGN KEY(lab_id) REFERENCES labs(id),
                FOREIGN KEY(target_id) REFERENCES lab_targets(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_runs_state
            ON agent_runs(state, created_at)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_runs_agent_id
            ON agent_runs(agent_id, created_at)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS agent_iterations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                iteration_number INTEGER NOT NULL,
                state TEXT NOT NULL,
                provider_name TEXT NOT NULL,
                model_name TEXT NOT NULL,
                prompt_summary TEXT,
                response_json TEXT,
                decision TEXT,
                tokens_in INTEGER NOT NULL DEFAULT 0,
                tokens_out INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(run_id) REFERENCES agent_runs(run_id),
                UNIQUE(run_id, iteration_number)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_iterations_run_id
            ON agent_iterations(run_id, iteration_number)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS agent_checkpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                iteration_number INTEGER NOT NULL,
                state TEXT NOT NULL,
                checkpoint_json TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(run_id) REFERENCES agent_runs(run_id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_checkpoints_run_id
            ON agent_checkpoints(run_id, id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS agent_tool_calls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                iteration_number INTEGER NOT NULL,
                tool_name TEXT NOT NULL,
                input_json TEXT NOT NULL DEFAULT '{}',
                output_json TEXT,
                authorized INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                error TEXT,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(run_id) REFERENCES agent_runs(run_id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_agent_tool_calls_run_id
            ON agent_tool_calls(run_id, id)
        """)

        # ------------------------------------------------------------------
        # Milestone 4: Persistent Autonomous CTF & Research Workflows
        # ------------------------------------------------------------------
        conn.execute("""
            CREATE TABLE IF NOT EXISTS workflow_definitions (
                workflow_id TEXT PRIMARY KEY,
                version TEXT NOT NULL,
                name TEXT NOT NULL,
                domain TEXT NOT NULL,
                description TEXT NOT NULL,
                steps_json TEXT NOT NULL,
                default_budget_json TEXT NOT NULL DEFAULT '{}',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS workflow_runs (
                run_id TEXT PRIMARY KEY,
                workflow_id TEXT NOT NULL,
                workflow_version TEXT NOT NULL,
                domain TEXT NOT NULL,
                objective TEXT NOT NULL,
                research_status TEXT,
                state TEXT NOT NULL DEFAULT 'queued',
                current_step TEXT,
                task_id INTEGER,
                challenge_id INTEGER,
                lab_id INTEGER,
                target_id INTEGER,
                scope_id INTEGER,
                provider_name TEXT NOT NULL DEFAULT 'mock',
                model_name TEXT,
                input_json TEXT NOT NULL DEFAULT '{}',
                budget_json TEXT NOT NULL DEFAULT '{}',
                agent_run_refs_json TEXT NOT NULL DEFAULT '[]',
                approval_refs_json TEXT NOT NULL DEFAULT '[]',
                artifact_refs_json TEXT NOT NULL DEFAULT '[]',
                knowledge_refs_json TEXT NOT NULL DEFAULT '[]',
                error TEXT,
                started_at DATETIME,
                finished_at DATETIME,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(workflow_id) REFERENCES workflow_definitions(workflow_id),
                FOREIGN KEY(task_id) REFERENCES tasks(id),
                FOREIGN KEY(challenge_id) REFERENCES challenges(id),
                FOREIGN KEY(lab_id) REFERENCES labs(id),
                FOREIGN KEY(target_id) REFERENCES lab_targets(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_workflow_runs_state
            ON workflow_runs(state, created_at)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_workflow_runs_domain
            ON workflow_runs(domain, state)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS workflow_steps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                step_id TEXT NOT NULL,
                step_order INTEGER NOT NULL,
                step_type TEXT NOT NULL,
                agent_id TEXT,
                depends_on_json TEXT NOT NULL DEFAULT '[]',
                approval_required INTEGER NOT NULL DEFAULT 0,
                state TEXT NOT NULL DEFAULT 'pending',
                attempt_count INTEGER NOT NULL DEFAULT 0,
                max_retries INTEGER NOT NULL DEFAULT 2,
                timeout_seconds INTEGER NOT NULL DEFAULT 120,
                worker_id TEXT,
                lease_expires_at DATETIME,
                input_json TEXT NOT NULL DEFAULT '{}',
                output_json TEXT,
                error TEXT,
                agent_run_id TEXT,
                approval_id INTEGER,
                started_at DATETIME,
                finished_at DATETIME,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(run_id) REFERENCES workflow_runs(run_id),
                UNIQUE(run_id, step_id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_workflow_steps_run_id
            ON workflow_steps(run_id, step_order)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_workflow_steps_claim
            ON workflow_steps(state, lease_expires_at)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS workflow_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                step_id TEXT,
                event TEXT NOT NULL,
                from_state TEXT,
                to_state TEXT,
                details TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(run_id) REFERENCES workflow_runs(run_id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_workflow_events_run_id
            ON workflow_events(run_id, id)
        """)

        # ------------------------------------------------------------------
        # Milestone 5: Controlled Execution & Evidence Verification Engine
        # ------------------------------------------------------------------
        approval_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(approvals)")
        }
        if "request_hash" not in approval_cols:
            conn.execute("ALTER TABLE approvals ADD COLUMN request_hash TEXT")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS execution_requests (
                execution_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                request_hash TEXT NOT NULL,
                workflow_run_id TEXT,
                workflow_step_id TEXT,
                domain TEXT NOT NULL,
                challenge_id INTEGER,
                lab_id INTEGER,
                target_id INTEGER,
                operation TEXT NOT NULL,
                parameters_json TEXT NOT NULL DEFAULT '{}',
                scope_id INTEGER,
                approval_id INTEGER,
                hypothesis_id INTEGER,
                test_plan_ref TEXT,
                expected_evidence_types_json TEXT NOT NULL DEFAULT '[]',
                requesting_agent TEXT,
                state TEXT NOT NULL DEFAULT 'queued',
                timeout_seconds INTEGER NOT NULL DEFAULT 30,
                max_output_bytes INTEGER NOT NULL DEFAULT 16384,
                max_memory_mb INTEGER NOT NULL DEFAULT 512,
                max_cpus REAL NOT NULL DEFAULT 1.0,
                worker_id TEXT,
                lease_expires_at DATETIME,
                exit_status INTEGER,
                result_json TEXT,
                stdout_bounded TEXT,
                stderr_bounded TEXT,
                error TEXT,
                started_at DATETIME,
                finished_at DATETIME,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(challenge_id) REFERENCES challenges(id),
                FOREIGN KEY(lab_id) REFERENCES labs(id),
                FOREIGN KEY(target_id) REFERENCES lab_targets(id),
                FOREIGN KEY(scope_id) REFERENCES lab_scope(id),
                FOREIGN KEY(approval_id) REFERENCES approvals(id),
                FOREIGN KEY(hypothesis_id) REFERENCES research_hypotheses(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_execution_requests_state
            ON execution_requests(state, lease_expires_at)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_execution_requests_domain
            ON execution_requests(domain, state)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS execution_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                execution_id TEXT NOT NULL,
                event TEXT NOT NULL,
                from_state TEXT,
                to_state TEXT,
                actor TEXT,
                details TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(execution_id) REFERENCES execution_requests(execution_id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_execution_events_exec_id
            ON execution_events(execution_id, id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS evidence_records (
                evidence_id TEXT PRIMARY KEY,
                execution_id TEXT NOT NULL,
                workflow_run_id TEXT,
                domain TEXT NOT NULL,
                challenge_id INTEGER,
                lab_id INTEGER,
                target_id INTEGER,
                evidence_category TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                storage_reference TEXT NOT NULL,
                file_size INTEGER NOT NULL DEFAULT 0,
                collection_method TEXT NOT NULL,
                hypothesis_id INTEGER,
                finding_id INTEGER,
                test_plan_ref TEXT,
                verification_status TEXT NOT NULL DEFAULT 'not_tested',
                custody_events_json TEXT NOT NULL DEFAULT '[]',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(execution_id) REFERENCES execution_requests(execution_id),
                FOREIGN KEY(hypothesis_id) REFERENCES research_hypotheses(id),
                FOREIGN KEY(finding_id) REFERENCES research_findings(id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_evidence_records_exec_id
            ON evidence_records(execution_id, created_at)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_evidence_records_hyp_find
            ON evidence_records(hypothesis_id, finding_id)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS evidence_evaluations (
                evaluation_id TEXT PRIMARY KEY,
                evidence_id TEXT NOT NULL,
                execution_id TEXT NOT NULL,
                previous_status TEXT,
                new_status TEXT NOT NULL,
                evaluator TEXT NOT NULL,
                criteria_json TEXT NOT NULL DEFAULT '{}',
                rationale TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(evidence_id) REFERENCES evidence_records(evidence_id),
                FOREIGN KEY(execution_id) REFERENCES execution_requests(execution_id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_evidence_evaluations_ev_id
            ON evidence_evaluations(evidence_id, created_at)
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS verification_records (
                verification_id TEXT PRIMARY KEY,
                execution_id TEXT NOT NULL,
                domain TEXT NOT NULL,
                challenge_id INTEGER,
                lab_id INTEGER,
                target_id INTEGER,
                hypothesis_id INTEGER,
                finding_id INTEGER,
                evidence_ids_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL,
                criteria_passed INTEGER NOT NULL DEFAULT 0,
                criteria_json TEXT NOT NULL DEFAULT '{}',
                rationale TEXT NOT NULL,
                evaluator TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(execution_id) REFERENCES execution_requests(execution_id)
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_verification_records_exec_id
            ON verification_records(execution_id, created_at)
        """)

        # ------------------------------------------------------------------
        # Milestone 6: Active Lab Verification & Reproducibility columns
        # ------------------------------------------------------------------
        target_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(lab_targets)")
        }
        target_migrations = {
            "permitted_ports_json": "TEXT",
            "permitted_protocols_json": "TEXT",
            "authorization_status": "TEXT NOT NULL DEFAULT 'authorized'",
            "scope_id": "INTEGER REFERENCES lab_scope(id)",
        }
        for col, defn in target_migrations.items():
            if col not in target_cols:
                conn.execute(f"ALTER TABLE lab_targets ADD COLUMN {col} {defn}")

        exec_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(execution_requests)")
        }
        exec_migrations = {
            "previous_execution_id": "TEXT REFERENCES execution_requests(execution_id)",
            "runner_version": "TEXT",
            "comparison_json": "TEXT",
        }
        for col, defn in exec_migrations.items():
            if col not in exec_cols:
                conn.execute(f"ALTER TABLE execution_requests ADD COLUMN {col} {defn}")

        conn.commit()
