"""Centralized resource budget configuration and deterministic disk-space guard.

Security & reliability guarantees:
- Validates all limits strictly and fails fast on unsafe or malformed values.
- Distinguishes host disk capacity (e.g., `/mnt/c` on WSL2) from WSL's sparse
  virtual root filesystem so C: exhaustion cannot be masked.
- Never deletes user files, challenges, evidence, or databases automatically.
- Exposes no secrets, tokens, or raw environment dumps.
- Does not import `subprocess` or `docker_adapter`.
"""

from dataclasses import dataclass
import os
from pathlib import Path
import shutil

DEFAULT_MAX_CONCURRENT_AGENTS = 1
DEFAULT_MAX_DOCKER_WORKERS = 1
DEFAULT_MAX_ACTIVE_LAB_TARGETS = 2
DEFAULT_MAX_EXECUTION_DURATION_SECONDS = 600
DEFAULT_MIN_FREE_DISK_GB = 10.0
DEFAULT_MAX_AGENT_ITERATIONS = 10
DEFAULT_WORKER_MEMORY_GB = 2.0
DEFAULT_WORKER_CPUS = 2.0

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_BYTES_PER_GIB = 1024 ** 3


class ResourceConfigError(ValueError):
    """Raised when a resource limit environment variable is invalid or unsafe."""


class DiskSpaceError(RuntimeError):
    """Raised when available disk space falls below the configured minimum."""

    def __init__(self, message: str, status: dict):
        super().__init__(message)
        self.status = status


class ResourceLimitError(RuntimeError):
    """Raised when a concurrency or capacity budget is exceeded."""

    def __init__(self, message: str, status: dict):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class ResourceConfig:
    max_concurrent_agents: int = DEFAULT_MAX_CONCURRENT_AGENTS
    max_docker_workers: int = DEFAULT_MAX_DOCKER_WORKERS
    max_active_lab_targets: int = DEFAULT_MAX_ACTIVE_LAB_TARGETS
    max_execution_duration_seconds: int = DEFAULT_MAX_EXECUTION_DURATION_SECONDS
    min_free_disk_gb: float = DEFAULT_MIN_FREE_DISK_GB
    max_agent_iterations: int = DEFAULT_MAX_AGENT_ITERATIONS
    default_worker_memory_gb: float = DEFAULT_WORKER_MEMORY_GB
    default_worker_cpus: float = DEFAULT_WORKER_CPUS
    host_disk_path: str = "/mnt/c"
    wsl_disk_path: str = str(_PROJECT_ROOT)

    @property
    def min_free_disk_bytes(self) -> int:
        return int(self.min_free_disk_gb * _BYTES_PER_GIB)

    def to_public_dict(self) -> dict:
        return {
            "max_concurrent_agents": self.max_concurrent_agents,
            "max_docker_workers": self.max_docker_workers,
            "max_active_lab_targets": self.max_active_lab_targets,
            "max_execution_duration_seconds": self.max_execution_duration_seconds,
            "min_free_disk_gb": self.min_free_disk_gb,
            "max_agent_iterations": self.max_agent_iterations,
            "default_worker_memory_gb": self.default_worker_memory_gb,
            "default_worker_cpus": self.default_worker_cpus,
        }


def _parse_int_env(
    env: dict[str, str],
    name: str,
    default: int,
    *,
    min_value: int,
    max_value: int,
) -> int:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    text = raw.strip()
    if text.lower() in {"true", "false"}:
        raise ResourceConfigError(f"{name} must be an integer, got boolean string")
    try:
        value = int(text)
    except ValueError as exc:
        raise ResourceConfigError(f"{name} must be a valid integer") from exc
    if value < min_value or value > max_value:
        raise ResourceConfigError(
            f"{name} must be between {min_value} and {max_value} (got {value})"
        )
    return value


def _parse_float_env(
    env: dict[str, str],
    name: str,
    default: float,
    *,
    min_value: float,
    max_value: float,
) -> float:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    text = raw.strip()
    if text.lower() in {"true", "false", "nan", "inf", "-inf"}:
        raise ResourceConfigError(f"{name} must be a finite number")
    try:
        value = float(text)
    except ValueError as exc:
        raise ResourceConfigError(f"{name} must be a valid number") from exc
    if value < min_value or value > max_value:
        raise ResourceConfigError(
            f"{name} must be between {min_value} and {max_value} (got {value})"
        )
    return value


def _default_host_disk_path() -> str:
    return "/mnt/c" if Path("/mnt/c").exists() else "/"


def load_resource_config(environ: dict[str, str] | None = None) -> ResourceConfig:
    """Load and validate centralized resource limits from environment variables."""
    env = os.environ if environ is None else environ
    host_path = env.get("HOST_DISK_PATH", "").strip() or _default_host_disk_path()
    wsl_path = env.get("WSL_DISK_PATH", "").strip() or str(_PROJECT_ROOT)

    return ResourceConfig(
        max_concurrent_agents=_parse_int_env(
            env, "MAX_CONCURRENT_AGENTS", DEFAULT_MAX_CONCURRENT_AGENTS, min_value=1, max_value=16
        ),
        max_docker_workers=_parse_int_env(
            env, "MAX_DOCKER_WORKERS", DEFAULT_MAX_DOCKER_WORKERS, min_value=1, max_value=8
        ),
        max_active_lab_targets=_parse_int_env(
            env, "MAX_ACTIVE_LAB_TARGETS", DEFAULT_MAX_ACTIVE_LAB_TARGETS, min_value=1, max_value=16
        ),
        max_execution_duration_seconds=_parse_int_env(
            env,
            "MAX_EXECUTION_DURATION_SECONDS",
            DEFAULT_MAX_EXECUTION_DURATION_SECONDS,
            min_value=10,
            max_value=86400,
        ),
        min_free_disk_gb=_parse_float_env(
            env, "MIN_FREE_DISK_GB", DEFAULT_MIN_FREE_DISK_GB, min_value=1.0, max_value=500.0
        ),
        max_agent_iterations=_parse_int_env(
            env, "MAX_AGENT_ITERATIONS", DEFAULT_MAX_AGENT_ITERATIONS, min_value=1, max_value=200
        ),
        default_worker_memory_gb=_parse_float_env(
            env, "DEFAULT_WORKER_MEMORY_GB", DEFAULT_WORKER_MEMORY_GB, min_value=0.25, max_value=16.0
        ),
        default_worker_cpus=_parse_float_env(
            env, "DEFAULT_WORKER_CPUS", DEFAULT_WORKER_CPUS, min_value=0.25, max_value=16.0
        ),
        host_disk_path=host_path,
        wsl_disk_path=wsl_path,
    )


def _measure_disk(path_str: str) -> dict:
    """Measure filesystem usage without throwing on missing paths."""
    candidate = Path(path_str)
    probe = candidate
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    try:
        usage = shutil.disk_usage(probe)
    except OSError as exc:
        return {
            "available": False,
            "error": type(exc).__name__,
            "total_gb": None,
            "free_gb": None,
            "free_bytes": None,
        }
    return {
        "available": True,
        "total_gb": round(usage.total / _BYTES_PER_GIB, 2),
        "free_gb": round(usage.free / _BYTES_PER_GIB, 2),
        "free_bytes": int(usage.free),
    }


def _record_system_event(conn, event: str, actor: str, details: str) -> None:
    try:
        conn.execute(
            """INSERT INTO system_events (event, actor, details)
               VALUES (?, ?, ?)""",
            (event[:64], actor[:120], details[:1000]),
        )
    except Exception:
        # Never mask the primary disk/resource error if an audit table isn't present in an isolated test.
        pass


def check_disk_space(
    target_path: str | Path | None = None,
    *,
    config: ResourceConfig | None = None,
    required_bytes: int = 0,
    conn=None,
    action: str = "storage_write",
    actor: str = "system",
) -> dict:
    """Check host, WSL, and target filesystems against `min_free_disk_gb`.

    Uses the lowest available free space across host and target filesystems so
    a sparse WSL virtual disk never masks low host C: capacity.
    """
    cfg = config if config is not None else load_resource_config()
    if required_bytes < 0:
        raise ResourceConfigError("required_bytes cannot be negative")

    host_info = _measure_disk(cfg.host_disk_path)
    wsl_info = _measure_disk(cfg.wsl_disk_path)
    target_info = _measure_disk(str(target_path)) if target_path is not None else wsl_info

    # Combine measurements; ignore duplicate labels by tracking (label, free_bytes).
    candidates: list[tuple[str, int]] = []
    if host_info["available"] and host_info["free_bytes"] is not None:
        candidates.append(("host_disk", host_info["free_bytes"]))
    if wsl_info["available"] and wsl_info["free_bytes"] is not None:
        candidates.append(("wsl_disk", wsl_info["free_bytes"]))
    if target_path is not None and target_info["available"] and target_info["free_bytes"] is not None:
        candidates.append(("target_disk", target_info["free_bytes"]))

    if not candidates:
        status = {
            "ok": False,
            "reason": "disk_measurement_unavailable",
            "limiting_filesystem": None,
            "effective_free_gb": None,
            "min_free_disk_gb": cfg.min_free_disk_gb,
            "required_bytes": required_bytes,
            "host_disk": host_info,
            "wsl_disk": wsl_info,
            "docker_storage": "not_queried",
        }
        if conn is not None:
            _record_system_event(
                conn,
                "disk_guard_rejected",
                actor,
                f"Rejected {action}: could not measure available disk space",
            )
        return status

    limiting_name, min_free_bytes = min(candidates, key=lambda pair: pair[1])
    projected_free_bytes = min_free_bytes - required_bytes
    ok = projected_free_bytes >= cfg.min_free_disk_bytes

    status = {
        "ok": ok,
        "reason": None if ok else "insufficient_disk_space",
        "limiting_filesystem": limiting_name,
        "effective_free_gb": round(min_free_bytes / _BYTES_PER_GIB, 2),
        "projected_free_gb": round(max(0, projected_free_bytes) / _BYTES_PER_GIB, 2),
        "min_free_disk_gb": cfg.min_free_disk_gb,
        "required_bytes": required_bytes,
        "host_disk": host_info,
        "wsl_disk": wsl_info,
        "docker_storage": "not_queried",
    }

    if not ok and conn is not None:
        _record_system_event(
            conn,
            "disk_guard_rejected",
            actor,
            (
                f"Rejected {action}: {limiting_name} has "
                f"{status['effective_free_gb']} GiB free "
                f"(minimum required: {cfg.min_free_disk_gb} GiB)"
            ),
        )

    return status


def enforce_disk_space(
    target_path: str | Path | None = None,
    *,
    config: ResourceConfig | None = None,
    required_bytes: int = 0,
    conn=None,
    action: str = "storage_write",
    actor: str = "system",
) -> dict:
    """Raise `DiskSpaceError` if free space violates `min_free_disk_gb`."""
    status = check_disk_space(
        target_path,
        config=config,
        required_bytes=required_bytes,
        conn=conn,
        action=action,
        actor=actor,
    )
    if not status["ok"]:
        raise DiskSpaceError(
            (
                f"Insufficient disk space for {action} on "
                f"{status['limiting_filesystem'] or 'unknown filesystem'}: "
                f"{status['effective_free_gb']} GiB free, minimum {status['min_free_disk_gb']} GiB required. "
                "No files were deleted automatically."
            ),
            status=status,
        )
    return status


def check_worker_concurrency(conn, *, config: ResourceConfig | None = None) -> dict:
    """Check whether another worker task may run without exceeding `max_docker_workers`.

    Counts leased active running tasks (`lease_expires_at IS NOT NULL`) so
    pre-migration legacy rows with NULL leases are reported separately rather
    than permanently deadlocking the worker queue.
    """
    cfg = config if config is not None else load_resource_config()
    active_leased = conn.execute(
        """SELECT COUNT(*) FROM tasks
           WHERE status = 'running' AND lease_expires_at IS NOT NULL"""
    ).fetchone()[0]
    legacy_unleased = conn.execute(
        """SELECT COUNT(*) FROM tasks
           WHERE status = 'running' AND lease_expires_at IS NULL"""
    ).fetchone()[0]

    allowed = active_leased < cfg.max_docker_workers
    return {
        "allowed": allowed,
        "active_workers": active_leased,
        "legacy_unleased_running": legacy_unleased,
        "max_docker_workers": cfg.max_docker_workers,
    }


def check_agent_concurrency(
    *,
    active_agents: int,
    config: ResourceConfig | None = None,
) -> dict:
    """Check whether another concurrent AI agent run is permitted."""
    cfg = config if config is not None else load_resource_config()
    if active_agents < 0:
        raise ResourceConfigError("active_agents cannot be negative")
    allowed = active_agents < cfg.max_concurrent_agents
    return {
        "allowed": allowed,
        "active_agents": active_agents,
        "max_concurrent_agents": cfg.max_concurrent_agents,
    }


def check_lab_target_capacity(conn, *, config: ResourceConfig | None = None) -> dict:
    """Check whether another active lab target can be registered."""
    cfg = config if config is not None else load_resource_config()
    active_targets = conn.execute(
        "SELECT COUNT(*) FROM lab_targets WHERE status = 'active'"
    ).fetchone()[0]
    allowed = active_targets < cfg.max_active_lab_targets
    return {
        "allowed": allowed,
        "active_lab_targets": active_targets,
        "max_active_lab_targets": cfg.max_active_lab_targets,
    }


def get_resource_status(
    conn=None,
    *,
    config: ResourceConfig | None = None,
    active_agents: int = 0,
) -> dict:
    """Return a non-secret summary of resource limits, disk state, and active usage."""
    cfg = config if config is not None else load_resource_config()
    disk = check_disk_space(config=cfg)
    usage: dict = {
        "active_agents": active_agents,
        "active_workers": None,
        "legacy_unleased_running": None,
        "active_lab_targets": None,
    }
    if conn is not None:
        w = check_worker_concurrency(conn, config=cfg)
        lt = check_lab_target_capacity(conn, config=cfg)
        usage["active_workers"] = w["active_workers"]
        usage["legacy_unleased_running"] = w["legacy_unleased_running"]
        usage["active_lab_targets"] = lt["active_lab_targets"]

    return {
        "limits": cfg.to_public_dict(),
        "disk": disk,
        "usage": usage,
    }
