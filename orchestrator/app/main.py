import json
import os
import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from ..scope_engine import (
    ALLOWED_ENVIRONMENT_TYPES,
    ALLOWED_HYPOTHESIS_CATEGORIES,
    ALLOWED_LAB_STATUSES,
    ALLOWED_PROTOCOLS,
    ALLOWED_RESEARCH_STATUSES,
    ALLOWED_SEVERITIES,
    ALLOWED_TARGET_STATUSES,
    ALLOWED_TARGET_TYPES,
    ALLOWED_VERSION_SOURCES,
    validate_action_list,
    validate_evidence_reference,
    validate_internal_network,
    validate_scope_request,
    validate_target_host,
)
from .database import (
    format_utc,
    get_connection,
    initialize_database,
    parse_utc,
    utc_now,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

app = FastAPI(title="Cyber Platform Task Runner")

ALLOWED_CATEGORIES = {
    "crypto", "forensics", "web", "reverse", "general",
}

ANALYSIS_OPERATIONS = {
    "challenge_basic_inspection",
    "challenge_string_extraction",
    "challenge_image_analysis",
    "challenge_binary_analysis",
    "challenge_archive_inspection",
}

ALLOWED_OPERATIONS = {
    "self_test",
    "worker_health_check",
    "worker_environment_test",
    *ANALYSIS_OPERATIONS,
}

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

DEFAULT_LEASE_SECONDS = 60
DEFAULT_MAX_ATTEMPTS = 3


class TaskRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    category: str
    operation: str | None = None
    challenge_id: int | None = Field(default=None, ge=1)
    target_relative_path: str | None = Field(default=None, max_length=512)
    min_string_length: int | None = Field(default=None, ge=4, le=64)


class AnalysisRequest(BaseModel):
    operation: str
    relative_path: str = Field(min_length=1, max_length=512)
    min_string_length: int | None = Field(default=None, ge=4, le=64)


class ArtifactMetadataPayload(BaseModel):
    artifact_type: str = Field(min_length=1, max_length=64)
    relative_path: str = Field(min_length=1, max_length=512)
    sha256: str = Field(min_length=64, max_length=64)
    file_size: int = Field(ge=0)


class TaskResult(BaseModel):
    result: str = Field(min_length=1, max_length=10000)
    summary_json: str | None = Field(default=None, max_length=10000)
    artifacts: list[ArtifactMetadataPayload] = Field(default_factory=list, max_length=10)


class TaskError(BaseModel):
    error: str = Field(min_length=1, max_length=4000)


def _validate_relative_path(raw_path: str) -> str:
    if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
        raise HTTPException(400, "Invalid relative file path")
    if "\\" in raw_path or raw_path.startswith("/"):
        raise HTTPException(400, "File path must be a relative POSIX path")
    if len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha():
        raise HTTPException(400, "Windows drive paths are not allowed")
    parts = raw_path.split("/")
    for part in parts:
        if not part or part in {".", ".."}:
            raise HTTPException(400, "Path traversal or empty segment is not allowed")
        if part.endswith((" ", ".")):
            raise HTTPException(400, "Unsafe trailing character in path segment")
    return "/".join(parts)


def _validate_artifact_payload(
    artifact: ArtifactMetadataPayload,
    challenge_uid: str,
) -> None:
    expected_prefix = f"workspace/challenges/{challenge_uid}/analysis/"
    norm = _validate_relative_path(artifact.relative_path)
    if not norm.startswith(expected_prefix):
        raise HTTPException(400, "Artifact path escapes challenge analysis directory")
    if not _SHA256_HEX_RE.match(artifact.sha256):
        raise HTTPException(400, "Artifact SHA-256 digest is invalid")


def _read_positive_int_env(var_name: str, default: int) -> int:
    raw = os.getenv(var_name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise HTTPException(
            503, f"Invalid configuration for {var_name}"
        ) from exc
    if value < 1:
        raise HTTPException(503, f"Invalid configuration for {var_name}")
    return value


def get_lease_seconds() -> int:
    return _read_positive_int_env("TASK_LEASE_SECONDS", DEFAULT_LEASE_SECONDS)


def get_max_attempts() -> int:
    return _read_positive_int_env("MAX_TASK_ATTEMPTS", DEFAULT_MAX_ATTEMPTS)


def _allowed_operations_clause() -> tuple[str, tuple[str, ...]]:
    ops = tuple(sorted(ALLOWED_OPERATIONS))
    placeholders = ", ".join("?" for _ in ops)
    return placeholders, ops


def _is_lease_expired(lease_expires_at: str | None, now: datetime) -> bool:
    """Return True when a lease is missing, malformed, or at/past expiry.

    Fails closed so stale or unleased workers cannot extend or overwrite tasks.
    """
    expires_at = parse_utc(lease_expires_at)
    if expires_at is None:
        return True
    return expires_at <= now


def recover_expired_leases(
    conn,
    now: datetime,
    max_attempts: int,
) -> list[dict]:
    """Requeue or fail running tasks whose lease has expired.

    Must be called inside an active write transaction (BEGIN IMMEDIATE).
    Legacy running rows with lease_expires_at IS NULL are left untouched so
    pre-migration rows are not silently altered on upgrade.
    """
    now_str = format_utc(now)
    rows = conn.execute(
        """SELECT id, worker_id, attempt_count, lease_expires_at
           FROM tasks
           WHERE status = 'running'
             AND lease_expires_at IS NOT NULL
           ORDER BY id"""
    ).fetchall()

    recovered = []
    for row in rows:
        raw_lease = row["lease_expires_at"]
        expires_at = parse_utc(raw_lease)
        is_malformed = expires_at is None
        if not is_malformed and expires_at > now:
            continue

        task_id = row["id"]
        previous_worker = row["worker_id"]
        attempts = row["attempt_count"] if row["attempt_count"] is not None else 0

        if attempts < max_attempts:
            cursor = conn.execute(
                """UPDATE tasks
                   SET status = 'queued',
                       worker_id = NULL,
                       started_at = NULL,
                       lease_expires_at = NULL
                   WHERE id = ?
                     AND status = 'running'
                     AND lease_expires_at = ?""",
                (task_id, raw_lease),
            )
            if cursor.rowcount == 1:
                detail_prefix = (
                    "Malformed lease timestamp; lease expired"
                    if is_malformed
                    else "Lease expired"
                )
                conn.execute(
                    """INSERT INTO task_events (task_id, event, details)
                       VALUES (?, ?, ?)""",
                    (
                        task_id,
                        "recovered",
                        (
                            f"{detail_prefix} for {previous_worker or 'unknown'}; "
                            f"requeued (attempt {attempts}/{max_attempts})"
                        ),
                    ),
                )
                conn.execute(
                    """UPDATE analysis_runs
                       SET status = 'queued',
                           started_at = NULL
                       WHERE task_id = ? AND status = 'running'""",
                    (task_id,),
                )
                recovered.append({"id": task_id, "action": "requeued"})
        else:
            reason = (
                f"Malformed lease timestamp after maximum attempts ({attempts}/{max_attempts})"
                if is_malformed
                else f"Lease expired after maximum attempts ({attempts}/{max_attempts})"
            )
            cursor = conn.execute(
                """UPDATE tasks
                   SET status = 'failed',
                       error = ?,
                       finished_at = ?,
                       lease_expires_at = NULL
                   WHERE id = ?
                     AND status = 'running'
                     AND lease_expires_at = ?""",
                (reason, now_str, task_id, raw_lease),
            )
            if cursor.rowcount == 1:
                conn.execute(
                    """INSERT INTO task_events (task_id, event, details)
                       VALUES (?, ?, ?)""",
                    (
                        task_id,
                        "failed",
                        f"{reason} (last worker: {previous_worker or 'unknown'})",
                    ),
                )
                conn.execute(
                    """UPDATE analysis_runs
                       SET status = 'failed',
                           error = ?,
                           finished_at = ?
                       WHERE task_id = ? AND status IN ('queued', 'running')""",
                    (reason, now_str, task_id),
                )
                recovered.append({"id": task_id, "action": "failed"})

    return recovered


def authenticate_worker(
    x_worker_token: str | None = Header(default=None, alias="X-Worker-Token"),
) -> str:
    configured_token = os.getenv("WORKER_API_TOKEN")
    worker_id = os.getenv("WORKER_ID")

    if not configured_token or not worker_id:
        raise HTTPException(503, "Worker authentication is not configured")

    if not x_worker_token or not secrets.compare_digest(
        x_worker_token, configured_token
    ):
        raise HTTPException(401, "Invalid or missing worker token")

    worker_id = worker_id.strip()
    if not worker_id:
        raise HTTPException(503, "Worker identity is not configured")

    return worker_id


@app.on_event("startup")
def startup():
    initialize_database()


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/challenges")
def list_challenges():
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT id, challenge_uid, name, original_filename, sha256,
                      file_size, detected_type, category, status,
                      created_at, workspace_path, error
               FROM challenges
               ORDER BY id DESC"""
        ).fetchall()
        return [dict(row) for row in rows]


@app.get("/challenges/{challenge_id}")
def get_challenge(challenge_id: int):
    with get_connection() as conn:
        row = conn.execute(
            """SELECT id, challenge_uid, name, original_filename, sha256,
                      file_size, detected_type, category, status,
                      created_at, workspace_path, error
               FROM challenges
               WHERE id = ?""",
            (challenge_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Challenge not found")
        return dict(row)


@app.get("/challenges/{challenge_id}/files")
def list_challenge_files(challenge_id: int):
    with get_connection() as conn:
        challenge = conn.execute(
            "SELECT id FROM challenges WHERE id = ?",
            (challenge_id,),
        ).fetchone()
        if challenge is None:
            raise HTTPException(404, "Challenge not found")

        rows = conn.execute(
            """SELECT id, challenge_id, relative_path, sha256, file_size, detected_type
               FROM challenge_files
               WHERE challenge_id = ?
               ORDER BY id""",
            (challenge_id,),
        ).fetchall()
        return [dict(row) for row in rows]


@app.get("/challenges/{challenge_id}/status")
def get_challenge_status(challenge_id: int):
    with get_connection() as conn:
        challenge = conn.execute(
            """SELECT id, challenge_uid, status, detected_type,
                      workspace_path, error, created_at
               FROM challenges
               WHERE id = ?""",
            (challenge_id,),
        ).fetchone()
        if challenge is None:
            raise HTTPException(404, "Challenge not found")

        file_count = conn.execute(
            "SELECT COUNT(*) FROM challenge_files WHERE challenge_id = ?",
            (challenge_id,),
        ).fetchone()[0]

        events = conn.execute(
            """SELECT id, event, details, created_at
               FROM challenge_events
               WHERE challenge_id = ?
               ORDER BY id""",
            (challenge_id,),
        ).fetchall()

        return {
            **dict(challenge),
            "file_count": file_count,
            "events": [dict(e) for e in events],
        }


@app.post("/challenges/{challenge_id}/analyses")
def create_challenge_analysis(challenge_id: int, req: AnalysisRequest):
    if req.operation not in ANALYSIS_OPERATIONS:
        raise HTTPException(400, "Unsupported analysis operation")

    norm_rel = _validate_relative_path(req.relative_path)
    min_str_len = (
        req.min_string_length
        if req.operation == "challenge_string_extraction"
        else None
    )
    if req.operation == "challenge_string_extraction" and min_str_len is None:
        min_str_len = 6

    now_str = format_utc(utc_now())
    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")

        challenge = conn.execute(
            "SELECT id, challenge_uid, category, status FROM challenges WHERE id = ?",
            (challenge_id,),
        ).fetchone()
        if challenge is None:
            conn.rollback()
            raise HTTPException(404, "Challenge not found")
        if challenge["status"] == "rejected":
            conn.rollback()
            raise HTTPException(409, "Cannot analyze a rejected challenge")

        file_row = conn.execute(
            """SELECT id FROM challenge_files
               WHERE challenge_id = ? AND relative_path = ?""",
            (challenge_id, norm_rel),
        ).fetchone()
        if file_row is None:
            conn.rollback()
            raise HTTPException(404, "File does not belong to this challenge")

        task_category = (
            challenge["category"]
            if challenge["category"] in ALLOWED_CATEGORIES
            else "general"
        )
        task_name = f"{req.operation}: {norm_rel}"[:120]

        t_cursor = conn.execute(
            """INSERT INTO tasks (
                   name, category, operation, challenge_id,
                   target_relative_path, min_string_length
               ) VALUES (?, ?, ?, ?, ?, ?)""",
            (
                task_name,
                task_category,
                req.operation,
                challenge_id,
                norm_rel,
                min_str_len,
            ),
        )
        task_id = t_cursor.lastrowid

        a_cursor = conn.execute(
            """INSERT INTO analysis_runs (
                   challenge_id, task_id, operation,
                   target_relative_path, status, created_at
               ) VALUES (?, ?, ?, ?, 'queued', ?)""",
            (challenge_id, task_id, req.operation, norm_rel, now_str),
        )
        analysis_id = a_cursor.lastrowid

        conn.execute(
            """INSERT INTO task_events (task_id, event, details)
               VALUES (?, ?, ?)""",
            (
                task_id,
                "created",
                f"Queued {req.operation} (analysis_id={analysis_id}, challenge_id={challenge_id})",
            ),
        )
        conn.execute(
            """INSERT INTO challenge_events (challenge_id, event, details, created_at)
               VALUES (?, ?, ?, ?)""",
            (
                challenge_id,
                "analysis_queued",
                f"Queued {req.operation} for {norm_rel} (analysis_id={analysis_id}, task_id={task_id})",
                now_str,
            ),
        )
        conn.commit()

        return {
            "analysis_id": analysis_id,
            "task_id": task_id,
            "challenge_id": challenge_id,
            "operation": req.operation,
            "target_relative_path": norm_rel,
            "min_string_length": min_str_len,
            "status": "queued",
        }


@app.get("/challenges/{challenge_id}/analyses")
def list_challenge_analyses(challenge_id: int):
    with get_connection() as conn:
        challenge = conn.execute(
            "SELECT id FROM challenges WHERE id = ?",
            (challenge_id,),
        ).fetchone()
        if challenge is None:
            raise HTTPException(404, "Challenge not found")

        rows = conn.execute(
            """SELECT id, challenge_id, task_id, operation,
                      target_relative_path, status, started_at,
                      finished_at, error, created_at
               FROM analysis_runs
               WHERE challenge_id = ?
               ORDER BY id DESC""",
            (challenge_id,),
        ).fetchall()
        return [dict(row) for row in rows]


@app.get("/analyses/{analysis_id}")
def get_analysis(analysis_id: int):
    import json as _json

    with get_connection() as conn:
        run = conn.execute(
            """SELECT id, challenge_id, task_id, operation,
                      target_relative_path, status, summary_json,
                      started_at, finished_at, error, created_at
               FROM analysis_runs
               WHERE id = ?""",
            (analysis_id,),
        ).fetchone()
        if run is None:
            raise HTTPException(404, "Analysis run not found")

        artifacts = conn.execute(
            """SELECT id, analysis_id, artifact_type, relative_path,
                      sha256, file_size, created_at
               FROM analysis_artifacts
               WHERE analysis_id = ?
               ORDER BY id""",
            (analysis_id,),
        ).fetchall()

        data = dict(run)
        raw_summary = data.pop("summary_json", None)
        data["summary"] = None
        if raw_summary:
            try:
                data["summary"] = _json.loads(raw_summary)
            except _json.JSONDecodeError:
                data["summary"] = None
        data["artifacts"] = [dict(a) for a in artifacts]
        return data


@app.get("/analyses/{analysis_id}/artifacts")
def list_analysis_artifacts(analysis_id: int):
    with get_connection() as conn:
        run = conn.execute(
            "SELECT id FROM analysis_runs WHERE id = ?",
            (analysis_id,),
        ).fetchone()
        if run is None:
            raise HTTPException(404, "Analysis run not found")

        rows = conn.execute(
            """SELECT id, analysis_id, artifact_type, relative_path,
                      sha256, file_size, created_at
               FROM analysis_artifacts
               WHERE analysis_id = ?
               ORDER BY id""",
            (analysis_id,),
        ).fetchall()
        return [dict(row) for row in rows]


@app.get("/artifacts/{artifact_id}")
def get_artifact(artifact_id: int):
    with get_connection() as conn:
        row = conn.execute(
            """SELECT id, analysis_id, artifact_type, relative_path,
                      sha256, file_size, created_at
               FROM analysis_artifacts
               WHERE id = ?""",
            (artifact_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Artifact not found")
        return dict(row)


@app.post("/tasks")
def create_task(task: TaskRequest):
    name = task.name.strip()

    if not name:
        raise HTTPException(400, "Task name cannot be blank")

    if task.category not in ALLOWED_CATEGORIES:
        raise HTTPException(400, "Unsupported task category")

    if task.operation is not None and task.operation not in ALLOWED_OPERATIONS:
        raise HTTPException(400, "Unsupported operation")

    is_analysis = task.operation in ANALYSIS_OPERATIONS
    norm_rel: str | None = None
    min_str_len: int | None = None

    if is_analysis:
        if task.challenge_id is None:
            raise HTTPException(400, "Analysis operations require challenge_id")
        if not task.target_relative_path:
            raise HTTPException(400, "Analysis operations require target_relative_path")
        norm_rel = _validate_relative_path(task.target_relative_path)
        if task.operation == "challenge_string_extraction":
            min_str_len = task.min_string_length if task.min_string_length is not None else 6
    elif task.target_relative_path is not None:
        raise HTTPException(400, "target_relative_path is only allowed for analysis operations")

    now_str = format_utc(utc_now())
    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")

        if task.challenge_id is not None:
            challenge = conn.execute(
                "SELECT id, status FROM challenges WHERE id = ?",
                (task.challenge_id,),
            ).fetchone()
            if challenge is None:
                conn.rollback()
                raise HTTPException(404, "Challenge not found")
            if challenge["status"] == "rejected":
                conn.rollback()
                raise HTTPException(409, "Cannot queue a task for a rejected challenge")

            if is_analysis:
                file_row = conn.execute(
                    """SELECT id FROM challenge_files
                       WHERE challenge_id = ? AND relative_path = ?""",
                    (task.challenge_id, norm_rel),
                ).fetchone()
                if file_row is None:
                    conn.rollback()
                    raise HTTPException(404, "File does not belong to this challenge")

        cursor = conn.execute(
            """INSERT INTO tasks (
                   name, category, operation, challenge_id,
                   target_relative_path, min_string_length
               ) VALUES (?, ?, ?, ?, ?, ?)""",
            (name, task.category, task.operation, task.challenge_id, norm_rel, min_str_len),
        )
        task_id = cursor.lastrowid

        analysis_id = None
        if is_analysis:
            a_cursor = conn.execute(
                """INSERT INTO analysis_runs (
                       challenge_id, task_id, operation,
                       target_relative_path, status, created_at
                   ) VALUES (?, ?, ?, ?, 'queued', ?)""",
                (task.challenge_id, task_id, task.operation, norm_rel, now_str),
            )
            analysis_id = a_cursor.lastrowid

        details = (
            f"Task added to queue for challenge {task.challenge_id}"
            if task.challenge_id is not None
            else "Task added to queue"
        )
        conn.execute(
            """INSERT INTO task_events (task_id, event, details)
               VALUES (?, ?, ?)""",
            (task_id, "created", details),
        )
        conn.commit()

        return {
            "id": task_id,
            "name": name,
            "category": task.category,
            "operation": task.operation,
            "challenge_id": task.challenge_id,
            "target_relative_path": norm_rel,
            "analysis_id": analysis_id,
            "status": "queued",
        }


@app.get("/tasks")
def list_tasks():
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM tasks ORDER BY id DESC"
        ).fetchall()
        return [dict(row) for row in rows]


@app.post("/tasks/claim-next")
def claim_next_task(worker_id: str = Depends(authenticate_worker)):
    lease_seconds = get_lease_seconds()
    max_attempts = get_max_attempts()
    placeholders, allowed_ops = _allowed_operations_clause()

    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")

        now = utc_now()
        now_str = format_utc(now)
        expires_str = format_utc(now + timedelta(seconds=lease_seconds))

        # Recover expired leases atomically before selecting the next task.
        recover_expired_leases(conn, now, max_attempts)

        if not allowed_ops:
            conn.commit()
            return {"status": "empty"}

        task = conn.execute(
            f"""SELECT id, name, category, operation, challenge_id,
                       target_relative_path, min_string_length, attempt_count
                FROM tasks
                WHERE status = 'queued'
                  AND operation IN ({placeholders})
                ORDER BY id
                LIMIT 1""",
            allowed_ops,
        ).fetchone()

        if task is None:
            conn.commit()
            return {"status": "empty"}

        next_attempt = (
            task["attempt_count"] if task["attempt_count"] is not None else 0
        ) + 1

        cursor = conn.execute(
            f"""UPDATE tasks
                SET status = 'running',
                    worker_id = ?,
                    attempt_count = COALESCE(attempt_count, 0) + 1,
                    started_at = ?,
                    lease_expires_at = ?,
                    finished_at = NULL,
                    result = NULL,
                    error = NULL
                WHERE id = ?
                  AND status = 'queued'
                  AND operation IN ({placeholders})""",
            (worker_id, now_str, expires_str, task["id"], *allowed_ops),
        )

        if cursor.rowcount != 1:
            conn.rollback()
            raise HTTPException(409, "Task claim conflict")

        conn.execute(
            """INSERT INTO task_events (task_id, event, details)
               VALUES (?, ?, ?)""",
            (
                task["id"],
                "claimed",
                (
                    f"Task claimed by {worker_id} "
                    f"(attempt {next_attempt}, lease expires {expires_str})"
                ),
            ),
        )

        challenge_uid = None
        if task["challenge_id"] is not None:
            crow = conn.execute(
                "SELECT challenge_uid FROM challenges WHERE id = ?",
                (task["challenge_id"],),
            ).fetchone()
            if crow is not None:
                challenge_uid = crow["challenge_uid"]

        arow = conn.execute(
            "SELECT id FROM analysis_runs WHERE task_id = ? ORDER BY id DESC LIMIT 1",
            (task["id"],),
        ).fetchone()
        analysis_id = arow["id"] if arow is not None else None
        if analysis_id is not None:
            conn.execute(
                """UPDATE analysis_runs
                   SET status = 'running',
                       started_at = ?
                   WHERE id = ?""",
                (now_str, analysis_id),
            )

        conn.commit()

        return {
            "id": task["id"],
            "name": task["name"],
            "category": task["category"],
            "operation": task["operation"],
            "challenge_id": task["challenge_id"],
            "challenge_uid": challenge_uid,
            "target_relative_path": task["target_relative_path"],
            "min_string_length": task["min_string_length"],
            "analysis_id": analysis_id,
            "status": "running",
            "worker_id": worker_id,
            "attempt_count": next_attempt,
            "lease_expires_at": expires_str,
        }


@app.post("/tasks/{task_id}/claim")
def claim_task(
    task_id: int,
    worker_id: str = Depends(authenticate_worker),
):
    lease_seconds = get_lease_seconds()
    max_attempts = get_max_attempts()
    placeholders, allowed_ops = _allowed_operations_clause()

    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")

        now = utc_now()
        now_str = format_utc(now)
        expires_str = format_utc(now + timedelta(seconds=lease_seconds))

        # Recover expired leases atomically before attempting to claim.
        recover_expired_leases(conn, now, max_attempts)

        task = conn.execute(
            """SELECT id, name, category, operation, challenge_id,
                      target_relative_path, min_string_length, status, attempt_count
               FROM tasks
               WHERE id = ?""",
            (task_id,),
        ).fetchone()

        if task is None or task["status"] != "queued":
            conn.rollback()
            raise HTTPException(409, "Task does not exist or is not queued")

        if task["operation"] not in ALLOWED_OPERATIONS:
            conn.rollback()
            raise HTTPException(409, "Task operation is not supported")

        next_attempt = (
            task["attempt_count"] if task["attempt_count"] is not None else 0
        ) + 1

        cursor = conn.execute(
            f"""UPDATE tasks
                SET status = 'running',
                    worker_id = ?,
                    attempt_count = COALESCE(attempt_count, 0) + 1,
                    started_at = ?,
                    lease_expires_at = ?,
                    finished_at = NULL,
                    result = NULL,
                    error = NULL
                WHERE id = ?
                  AND status = 'queued'
                  AND operation IN ({placeholders})""",
            (worker_id, now_str, expires_str, task_id, *allowed_ops),
        )

        if cursor.rowcount != 1:
            conn.rollback()
            raise HTTPException(409, "Task does not exist or is not queued")

        conn.execute(
            """INSERT INTO task_events (task_id, event, details)
               VALUES (?, ?, ?)""",
            (
                task_id,
                "claimed",
                (
                    f"Task claimed by {worker_id} "
                    f"(attempt {next_attempt}, lease expires {expires_str})"
                ),
            ),
        )
        challenge_uid = None
        if task["challenge_id"] is not None:
            crow = conn.execute(
                "SELECT challenge_uid FROM challenges WHERE id = ?",
                (task["challenge_id"],),
            ).fetchone()
            if crow is not None:
                challenge_uid = crow["challenge_uid"]

        arow = conn.execute(
            "SELECT id FROM analysis_runs WHERE task_id = ? ORDER BY id DESC LIMIT 1",
            (task_id,),
        ).fetchone()
        analysis_id = arow["id"] if arow is not None else None
        if analysis_id is not None:
            conn.execute(
                """UPDATE analysis_runs
                   SET status = 'running',
                       started_at = ?
                   WHERE id = ?""",
                (now_str, analysis_id),
            )

        conn.commit()

        return {
            "id": task_id,
            "name": task["name"],
            "category": task["category"],
            "operation": task["operation"],
            "challenge_id": task["challenge_id"],
            "challenge_uid": challenge_uid,
            "target_relative_path": task["target_relative_path"],
            "min_string_length": task["min_string_length"],
            "analysis_id": analysis_id,
            "status": "running",
            "worker_id": worker_id,
            "attempt_count": next_attempt,
            "lease_expires_at": expires_str,
        }


@app.post("/tasks/{task_id}/heartbeat")
def heartbeat_task(
    task_id: int,
    worker_id: str = Depends(authenticate_worker),
):
    lease_seconds = get_lease_seconds()

    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")

        now = utc_now()
        new_expires_str = format_utc(now + timedelta(seconds=lease_seconds))

        task = conn.execute(
            """SELECT id, status, worker_id, lease_expires_at, challenge_id
               FROM tasks
               WHERE id = ?""",
            (task_id,),
        ).fetchone()

        if task is None:
            conn.rollback()
            raise HTTPException(404, "Task not found")

        if task["status"] != "running":
            conn.rollback()
            raise HTTPException(409, "Task is not running")

        if task["worker_id"] != worker_id:
            conn.rollback()
            raise HTTPException(409, "Task is owned by another worker")

        # Never revive an expired, missing, or malformed lease.
        if _is_lease_expired(task["lease_expires_at"], now):
            conn.rollback()
            raise HTTPException(409, "Task lease has expired")

        cursor = conn.execute(
            """UPDATE tasks
               SET lease_expires_at = ?
               WHERE id = ?
                 AND status = 'running'
                 AND worker_id = ?
                 AND lease_expires_at = ?""",
            (new_expires_str, task_id, worker_id, task["lease_expires_at"]),
        )

        if cursor.rowcount != 1:
            conn.rollback()
            raise HTTPException(409, "Task lease could not be extended")

        # Intentionally do not write an audit event on every heartbeat.
        conn.commit()

        return {
            "id": task_id,
            "status": "running",
            "worker_id": worker_id,
            "lease_expires_at": new_expires_str,
        }


@app.post("/tasks/{task_id}/complete")
def complete_task(
    task_id: int,
    payload: TaskResult,
    worker_id: str = Depends(authenticate_worker),
):
    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")

        now = utc_now()
        now_str = format_utc(now)

        task = conn.execute(
            """SELECT id, status, worker_id, lease_expires_at, challenge_id
               FROM tasks
               WHERE id = ?""",
            (task_id,),
        ).fetchone()

        if (
            task is None
            or task["status"] != "running"
            or task["worker_id"] != worker_id
        ):
            conn.rollback()
            raise HTTPException(
                409, "Task is not running or is owned by another worker"
            )

        # Reject stale workers after lease expiration (fail closed on NULL/invalid).
        if _is_lease_expired(task["lease_expires_at"], now):
            conn.rollback()
            raise HTTPException(409, "Task lease has expired")

        cursor = conn.execute(
            """UPDATE tasks
               SET status = 'completed',
                   result = ?,
                   finished_at = ?,
                   lease_expires_at = NULL
               WHERE id = ?
                 AND status = 'running'
                 AND worker_id = ?
                 AND lease_expires_at = ?""",
            (
                payload.result,
                now_str,
                task_id,
                worker_id,
                task["lease_expires_at"],
            ),
        )

        if cursor.rowcount != 1:
            conn.rollback()
            raise HTTPException(
                409, "Task is not running or is owned by another worker"
            )

        if payload.artifacts:
            if task["challenge_id"] is None:
                conn.rollback()
                raise HTTPException(400, "Artifacts require a challenge-linked task")
            crow = conn.execute(
                "SELECT challenge_uid FROM challenges WHERE id = ?",
                (task["challenge_id"],),
            ).fetchone()
            if crow is None:
                conn.rollback()
                raise HTTPException(400, "Linked challenge not found")
            for artifact in payload.artifacts:
                _validate_artifact_payload(artifact, crow["challenge_uid"])

        arow = conn.execute(
            "SELECT id, challenge_id FROM analysis_runs WHERE task_id = ? ORDER BY id DESC LIMIT 1",
            (task_id,),
        ).fetchone()
        if arow is not None:
            summary_text = payload.summary_json if payload.summary_json is not None else payload.result
            conn.execute(
                """UPDATE analysis_runs
                   SET status = 'completed',
                       summary_json = ?,
                       finished_at = ?,
                       error = NULL
                   WHERE id = ?""",
                (summary_text, now_str, arow["id"]),
            )
            for artifact in payload.artifacts:
                conn.execute(
                    """INSERT INTO analysis_artifacts (
                           analysis_id, artifact_type, relative_path,
                           sha256, file_size, created_at
                       ) VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        arow["id"],
                        artifact.artifact_type,
                        artifact.relative_path,
                        artifact.sha256,
                        artifact.file_size,
                        now_str,
                    ),
                )

        conn.execute(
            """INSERT INTO task_events (task_id, event, details)
               VALUES (?, ?, ?)""",
            (task_id, "completed", f"Task completed by {worker_id}"),
        )
        conn.commit()

        return {
            "id": task_id,
            "status": "completed",
            "worker_id": worker_id,
            "finished_at": now_str,
        }


@app.post("/tasks/{task_id}/fail")
def fail_task(
    task_id: int,
    payload: TaskError,
    worker_id: str = Depends(authenticate_worker),
):
    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")

        now = utc_now()
        now_str = format_utc(now)

        task = conn.execute(
            """SELECT id, status, worker_id, lease_expires_at, challenge_id
               FROM tasks
               WHERE id = ?""",
            (task_id,),
        ).fetchone()

        if (
            task is None
            or task["status"] != "running"
            or task["worker_id"] != worker_id
        ):
            conn.rollback()
            raise HTTPException(
                409, "Task is not running or is owned by another worker"
            )

        # Reject stale workers after lease expiration (fail closed on NULL/invalid).
        if _is_lease_expired(task["lease_expires_at"], now):
            conn.rollback()
            raise HTTPException(409, "Task lease has expired")

        cursor = conn.execute(
            """UPDATE tasks
               SET status = 'failed',
                   error = ?,
                   finished_at = ?,
                   lease_expires_at = NULL
               WHERE id = ?
                 AND status = 'running'
                 AND worker_id = ?
                 AND lease_expires_at = ?""",
            (
                payload.error,
                now_str,
                task_id,
                worker_id,
                task["lease_expires_at"],
            ),
        )

        if cursor.rowcount != 1:
            conn.rollback()
            raise HTTPException(
                409, "Task is not running or is owned by another worker"
            )

        conn.execute(
            """UPDATE analysis_runs
               SET status = 'failed',
                   error = ?,
                   finished_at = ?
               WHERE task_id = ? AND status IN ('queued', 'running')""",
            (payload.error, now_str, task_id),
        )

        conn.execute(
            """INSERT INTO task_events (task_id, event, details)
               VALUES (?, ?, ?)""",
            (task_id, "failed", f"Task failed by {worker_id}"),
        )
        conn.commit()

        return {
            "id": task_id,
            "status": "failed",
            "worker_id": worker_id,
            "finished_at": now_str,
        }


@app.get("/tasks/{task_id}/events")
def task_events(task_id: int):
    with get_connection() as conn:
        task = conn.execute(
            "SELECT id FROM tasks WHERE id = ?", (task_id,)
        ).fetchone()

        if task is None:
            raise HTTPException(404, "Task not found")

        rows = conn.execute(
            """SELECT * FROM task_events
               WHERE task_id = ?
               ORDER BY id""",
            (task_id,),
        ).fetchall()

        return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# Milestone 5: Lab Infrastructure, Targets, Scope, Approvals & Research API
# ---------------------------------------------------------------------------

class LabCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    environment_type: str
    network_identifier: str | None = Field(default=None, max_length=128)
    status: str = "active"


class TargetCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    software_name: str | None = Field(default=None, max_length=120)
    software_version: str | None = Field(default=None, max_length=64)
    target_type: str = "web_app"
    host_identifier: str = Field(min_length=1, max_length=128)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = Field(default="https")
    environment: str = Field(min_length=1, max_length=64)
    authorization_notes: str | None = Field(default=None, max_length=1000)
    service_info: str | None = Field(default=None, max_length=500)
    application_type: str | None = Field(default=None, max_length=120)
    technology_stack: str | None = Field(default=None, max_length=500)
    version_source: str | None = Field(default="manual")
    version_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    status: str = "active"


class ScopeCreateRequest(BaseModel):
    target_id: int | None = Field(default=None, ge=1)
    permitted_actions: list[str] = Field(min_length=1, max_length=50)
    prohibited_actions: list[str] = Field(default_factory=list, max_length=50)
    allowed_networks: list[str] = Field(default_factory=list, max_length=20)
    approval_required: bool = True
    max_requests: int = Field(default=10, ge=1, le=10000)
    max_execution_seconds: int = Field(default=60, ge=1, le=3600)
    expires_at: str = Field(min_length=1, max_length=64)


class ScopeValidateRequest(BaseModel):
    target_id: int = Field(ge=1)
    operation: str = Field(min_length=1, max_length=64)
    request_count: int = Field(default=1, ge=1, le=10000)
    approval_id: int | None = Field(default=None, ge=1)


class ApprovalCreateRequest(BaseModel):
    lab_id: int = Field(ge=1)
    target_id: int = Field(ge=1)
    requested_operation: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=1000)
    expires_at: str | None = Field(default=None, max_length=64)


class ApprovalDecisionRequest(BaseModel):
    status: str
    approver: str = Field(min_length=1, max_length=120)
    expires_at: str | None = Field(default=None, max_length=64)


class HypothesisCreateRequest(BaseModel):
    hypothesis_title: str = Field(min_length=1, max_length=160)
    vulnerability_category: str
    description: str = Field(min_length=1, max_length=4000)
    rationale: str | None = Field(default=None, max_length=2000)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    status: str = "proposed"


class FindingCreateRequest(BaseModel):
    lab_id: int = Field(ge=1)
    target_id: int = Field(ge=1)
    hypothesis_id: int | None = Field(default=None, ge=1)
    title: str = Field(min_length=1, max_length=160)
    severity: str
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    validation_status: str = "proposed"
    evidence_reference: str | None = Field(default=None, max_length=256)
    reproduction_notes: str | None = Field(default=None, max_length=4000)
    remediation: str | None = Field(default=None, max_length=4000)


def _format_scope_row(row) -> dict:
    data = dict(row)
    data["approval_required"] = bool(data["approval_required"])
    for key in ("permitted_actions", "prohibited_actions", "allowed_networks"):
        raw = data.get(key)
        try:
            data[key] = json.loads(raw) if raw else []
        except (TypeError, json.JSONDecodeError):
            data[key] = []
    return data


@app.post("/labs")
def create_lab(req: LabCreateRequest):
    name = req.name.strip()
    if not name:
        raise HTTPException(400, "Lab name cannot be blank")
    if req.environment_type not in ALLOWED_ENVIRONMENT_TYPES:
        raise HTTPException(400, "Unsupported environment_type")
    if req.status not in ALLOWED_LAB_STATUSES:
        raise HTTPException(400, "Unsupported lab status")

    network_id = None
    if req.network_identifier is not None and req.network_identifier.strip():
        try:
            network_id = validate_internal_network(req.network_identifier)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    lab_uid = f"lab-{secrets.token_hex(6)}"
    now_str = format_utc(utc_now())
    with get_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO labs (
                   lab_uid, name, description, environment_type,
                   network_identifier, status, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                lab_uid,
                name,
                req.description.strip() if req.description else None,
                req.environment_type,
                network_id,
                req.status,
                now_str,
                now_str,
            ),
        )
        lab_id = cursor.lastrowid
        conn.commit()
        row = conn.execute("SELECT * FROM labs WHERE id = ?", (lab_id,)).fetchone()
        return dict(row)


@app.get("/labs")
def list_labs():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM labs ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


@app.get("/labs/{lab_id}")
def get_lab(lab_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM labs WHERE id = ?", (lab_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Lab not found")
        return dict(row)


@app.get("/labs/{lab_id}/targets")
def list_lab_targets(lab_id: int):
    with get_connection() as conn:
        lab = conn.execute("SELECT id FROM labs WHERE id = ?", (lab_id,)).fetchone()
        if lab is None:
            raise HTTPException(404, "Lab not found")
        rows = conn.execute(
            "SELECT * FROM lab_targets WHERE lab_id = ? ORDER BY id DESC",
            (lab_id,),
        ).fetchall()
        return [dict(r) for r in rows]


@app.post("/labs/{lab_id}/targets")
def register_lab_target(lab_id: int, req: TargetCreateRequest):
    name = req.name.strip()
    if not name:
        raise HTTPException(400, "Target name cannot be blank")
    if req.target_type not in ALLOWED_TARGET_TYPES:
        raise HTTPException(400, "Unsupported target_type")
    if req.status not in ALLOWED_TARGET_STATUSES:
        raise HTTPException(400, "Unsupported target status")
    if req.protocol is not None and req.protocol not in ALLOWED_PROTOCOLS:
        raise HTTPException(400, "Unsupported protocol")
    if req.version_source is not None and req.version_source not in ALLOWED_VERSION_SOURCES:
        raise HTTPException(400, "Unsupported version_source")

    try:
        host = validate_target_host(req.host_identifier)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    target_uid = f"tgt-{secrets.token_hex(6)}"
    now_str = format_utc(utc_now())
    with get_connection() as conn:
        lab = conn.execute("SELECT id FROM labs WHERE id = ?", (lab_id,)).fetchone()
        if lab is None:
            raise HTTPException(404, "Lab not found")

        cursor = conn.execute(
            """INSERT INTO lab_targets (
                   lab_id, target_uid, name, software_name, software_version,
                   target_type, host_identifier, port, protocol, environment,
                   authorization_notes, service_info, application_type,
                   technology_stack, version_source, version_confidence,
                   status, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                lab_id,
                target_uid,
                name,
                req.software_name.strip() if req.software_name else None,
                req.software_version.strip() if req.software_version else None,
                req.target_type,
                host,
                req.port,
                req.protocol,
                req.environment.strip(),
                req.authorization_notes.strip() if req.authorization_notes else None,
                req.service_info.strip() if req.service_info else None,
                req.application_type.strip() if req.application_type else None,
                req.technology_stack.strip() if req.technology_stack else None,
                req.version_source,
                req.version_confidence,
                req.status,
                now_str,
                now_str,
            ),
        )
        target_id = cursor.lastrowid
        conn.commit()
        row = conn.execute("SELECT * FROM lab_targets WHERE id = ?", (target_id,)).fetchone()
        return dict(row)


@app.get("/targets")
def list_targets():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM lab_targets ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


@app.get("/targets/{target_id}")
def get_target(target_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM lab_targets WHERE id = ?", (target_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Target not found")
        return dict(row)


@app.post("/labs/{lab_id}/scope")
def create_lab_scope(lab_id: int, req: ScopeCreateRequest):
    try:
        permitted = validate_action_list(req.permitted_actions)
        prohibited = validate_action_list(req.prohibited_actions)
        networks = [validate_internal_network(n) for n in req.allowed_networks]
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    if not permitted:
        raise HTTPException(400, "permitted_actions cannot be empty")

    exp_dt = parse_utc(req.expires_at)
    if exp_dt is None:
        raise HTTPException(400, "expires_at must be a valid ISO-8601 UTC timestamp")

    now_str = format_utc(utc_now())
    with get_connection() as conn:
        lab = conn.execute("SELECT id FROM labs WHERE id = ?", (lab_id,)).fetchone()
        if lab is None:
            raise HTTPException(404, "Lab not found")

        if req.target_id is not None:
            target = conn.execute(
                "SELECT id, lab_id FROM lab_targets WHERE id = ?",
                (req.target_id,),
            ).fetchone()
            if target is None:
                raise HTTPException(404, "Target not found")
            if target["lab_id"] != lab_id:
                raise HTTPException(409, "Target does not belong to this lab")

        cursor = conn.execute(
            """INSERT INTO lab_scope (
                   lab_id, target_id, permitted_actions, prohibited_actions,
                   allowed_networks, approval_required, max_requests,
                   requests_used, max_execution_seconds, status, expires_at, created_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 'active', ?, ?)""",
            (
                lab_id,
                req.target_id,
                json.dumps(permitted),
                json.dumps(prohibited),
                json.dumps(networks),
                1 if req.approval_required else 0,
                req.max_requests,
                req.max_execution_seconds,
                format_utc(exp_dt),
                now_str,
            ),
        )
        scope_id = cursor.lastrowid
        conn.commit()
        row = conn.execute("SELECT * FROM lab_scope WHERE id = ?", (scope_id,)).fetchone()
        return _format_scope_row(row)


@app.get("/labs/{lab_id}/scope")
def list_lab_scope(lab_id: int):
    with get_connection() as conn:
        lab = conn.execute("SELECT id FROM labs WHERE id = ?", (lab_id,)).fetchone()
        if lab is None:
            raise HTTPException(404, "Lab not found")
        rows = conn.execute(
            "SELECT * FROM lab_scope WHERE lab_id = ? ORDER BY id DESC",
            (lab_id,),
        ).fetchall()
        return [_format_scope_row(r) for r in rows]


@app.post("/scope/{scope_id}/validate")
def validate_scope_endpoint(scope_id: int, req: ScopeValidateRequest):
    with get_connection() as conn:
        return validate_scope_request(
            conn,
            scope_id=scope_id,
            target_id=req.target_id,
            operation=req.operation,
            request_count=req.request_count,
            approval_id=req.approval_id,
        )


@app.post("/approvals")
def create_approval_request(req: ApprovalCreateRequest):
    try:
        actions = validate_action_list([req.requested_operation])
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    op = actions[0]

    expires_str = None
    if req.expires_at is not None:
        exp_dt = parse_utc(req.expires_at)
        if exp_dt is None:
            raise HTTPException(400, "expires_at must be a valid ISO-8601 UTC timestamp")
        expires_str = format_utc(exp_dt)

    action_uid = f"apr-{secrets.token_hex(6)}"
    now_str = format_utc(utc_now())
    with get_connection() as conn:
        lab = conn.execute("SELECT id FROM labs WHERE id = ?", (req.lab_id,)).fetchone()
        if lab is None:
            raise HTTPException(404, "Lab not found")
        target = conn.execute(
            "SELECT id, lab_id FROM lab_targets WHERE id = ?",
            (req.target_id,),
        ).fetchone()
        if target is None:
            raise HTTPException(404, "Target not found")
        if target["lab_id"] != req.lab_id:
            raise HTTPException(409, "Target does not belong to this lab")

        cursor = conn.execute(
            """INSERT INTO approvals (
                   action_uid, lab_id, target_id, requested_operation,
                   reason, status, created_at, expires_at
               ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)""",
            (action_uid, req.lab_id, req.target_id, op, req.reason.strip(), now_str, expires_str),
        )
        approval_id = cursor.lastrowid
        conn.commit()
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        return dict(row)


@app.post("/approvals/{approval_id}/decide")
def decide_approval(approval_id: int, req: ApprovalDecisionRequest):
    if req.status not in {"approved", "rejected", "revoked"}:
        raise HTTPException(400, "Decision status must be approved, rejected, or revoked")
    approver = req.approver.strip()
    if not approver:
        raise HTTPException(400, "Approver cannot be blank")

    now = utc_now()
    now_str = format_utc(now)
    expires_str = None
    if req.status == "approved":
        if not req.expires_at:
            expires_str = format_utc(now + timedelta(hours=1))
        else:
            exp_dt = parse_utc(req.expires_at)
            if exp_dt is None:
                raise HTTPException(400, "expires_at must be a valid ISO-8601 UTC timestamp")
            expires_str = format_utc(exp_dt)

    with get_connection() as conn:
        existing = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if existing is None:
            raise HTTPException(404, "Approval record not found")
        conn.execute(
            """UPDATE approvals
               SET status = ?,
                   approver = ?,
                   decided_at = ?,
                   expires_at = COALESCE(?, expires_at)
               WHERE id = ?""",
            (req.status, approver, now_str, expires_str, approval_id),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        return dict(row)


@app.get("/approvals")
def list_approvals():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM approvals ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


@app.get("/approvals/{approval_id}")
def get_approval(approval_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Approval record not found")
        return dict(row)


@app.post("/targets/{target_id}/hypotheses")
def create_hypothesis(target_id: int, req: HypothesisCreateRequest):
    if req.vulnerability_category not in ALLOWED_HYPOTHESIS_CATEGORIES:
        raise HTTPException(400, "Unsupported vulnerability_category")
    # Hypotheses must not be recorded as confirmed directly; confirmed belongs to findings with evidence.
    if req.status not in ALLOWED_RESEARCH_STATUSES or req.status == "confirmed":
        raise HTTPException(400, "Invalid hypothesis status (hypotheses cannot be marked confirmed)")

    now_str = format_utc(utc_now())
    with get_connection() as conn:
        target = conn.execute(
            "SELECT id, lab_id FROM lab_targets WHERE id = ?",
            (target_id,),
        ).fetchone()
        if target is None:
            raise HTTPException(404, "Target not found")

        cursor = conn.execute(
            """INSERT INTO research_hypotheses (
                   lab_id, target_id, hypothesis_title, vulnerability_category,
                   description, rationale, confidence, status, created_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                target["lab_id"],
                target_id,
                req.hypothesis_title.strip(),
                req.vulnerability_category,
                req.description.strip(),
                req.rationale.strip() if req.rationale else None,
                req.confidence,
                req.status,
                now_str,
            ),
        )
        hyp_id = cursor.lastrowid
        conn.commit()
        row = conn.execute(
            "SELECT * FROM research_hypotheses WHERE id = ?", (hyp_id,)
        ).fetchone()
        return dict(row)


@app.get("/targets/{target_id}/hypotheses")
def list_target_hypotheses(target_id: int):
    with get_connection() as conn:
        target = conn.execute("SELECT id FROM lab_targets WHERE id = ?", (target_id,)).fetchone()
        if target is None:
            raise HTTPException(404, "Target not found")
        rows = conn.execute(
            "SELECT * FROM research_hypotheses WHERE target_id = ? ORDER BY id DESC",
            (target_id,),
        ).fetchall()
        return [dict(r) for r in rows]


@app.post("/research/findings")
def create_research_finding(req: FindingCreateRequest):
    if req.severity not in ALLOWED_SEVERITIES:
        raise HTTPException(400, "Unsupported severity")
    if req.validation_status not in ALLOWED_RESEARCH_STATUSES:
        raise HTTPException(400, "Unsupported validation_status")

    try:
        evidence_ref = validate_evidence_reference(req.evidence_reference)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    if req.validation_status == "confirmed" and not evidence_ref:
        raise HTTPException(400, "Confirmed findings require an evidence_reference")

    now_str = format_utc(utc_now())
    with get_connection() as conn:
        lab = conn.execute("SELECT id FROM labs WHERE id = ?", (req.lab_id,)).fetchone()
        if lab is None:
            raise HTTPException(404, "Lab not found")
        target = conn.execute(
            "SELECT id, lab_id FROM lab_targets WHERE id = ?",
            (req.target_id,),
        ).fetchone()
        if target is None:
            raise HTTPException(404, "Target not found")
        if target["lab_id"] != req.lab_id:
            raise HTTPException(409, "Target does not belong to this lab")

        if req.hypothesis_id is not None:
            hyp = conn.execute(
                "SELECT id, lab_id, target_id FROM research_hypotheses WHERE id = ?",
                (req.hypothesis_id,),
            ).fetchone()
            if hyp is None:
                raise HTTPException(404, "Hypothesis not found")
            if hyp["lab_id"] != req.lab_id or hyp["target_id"] != req.target_id:
                raise HTTPException(409, "Hypothesis does not belong to this lab/target")

        cursor = conn.execute(
            """INSERT INTO research_findings (
                   lab_id, target_id, hypothesis_id, title, severity,
                   confidence, validation_status, evidence_reference,
                   reproduction_notes, remediation, created_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                req.lab_id,
                req.target_id,
                req.hypothesis_id,
                req.title.strip(),
                req.severity,
                req.confidence,
                req.validation_status,
                evidence_ref,
                req.reproduction_notes.strip() if req.reproduction_notes else None,
                req.remediation.strip() if req.remediation else None,
                now_str,
            ),
        )
        finding_id = cursor.lastrowid
        conn.commit()
        row = conn.execute("SELECT * FROM research_findings WHERE id = ?", (finding_id,)).fetchone()
        return dict(row)


@app.get("/research/findings")
def list_research_findings():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM research_findings ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]