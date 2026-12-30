"""Controlled non-destructive verification executor for authorized lab targets."""

import json
import socket

from .lab_runners import ACTIVE_RUNNERS, RUNNER_VERSION
from .models import ExecutionPolicyError


class ResearchExecutor:
    def __init__(self, runner=None, *, enable_active: bool = False, resolver=None):
        self._runner = runner
        self.enable_active = enable_active
        self.resolver = resolver

    def execute(
        self,
        *,
        operation: str,
        target: dict,
        parameters: dict,
        timeout_seconds: int,
        max_output_bytes: int,
        allowed_networks=None,
    ) -> dict:
        if self._runner is not None:
            raw = self._runner(
                operation=operation, target=target, parameters=parameters,
                timeout_seconds=timeout_seconds, allowed_networks=allowed_networks,
            )
            stdout = json.dumps(raw.get("diagnostics") or {}, sort_keys=True)[:max_output_bytes]
            return {
                "success": bool(raw.get("success")),
                "timed_out": bool(raw.get("timed_out", False)),
                "exit_status": int(raw.get("exit_status", 0 if raw.get("success") else 1)),
                "worker_id": str(raw.get("worker_id") or "research-runner-mock"),
                "runner_version": str(raw.get("runner_version") or RUNNER_VERSION),
                "stdout": stdout,
                "stderr": str(raw.get("stderr") or "")[:512],
                "diagnostics": raw.get("diagnostics") or {},
                "verification_criteria_met": bool(raw.get("verification_criteria_met", False)),
                "reproducible": bool(raw.get("reproducible", False)),
                "contradictory": bool(raw.get("contradictory", False)),
            }

        if self.enable_active and operation in ACTIVE_RUNNERS:
            fn = ACTIVE_RUNNERS[operation]
            try:
                raw = fn(
                    target=target,
                    parameters=parameters,
                    allowed_networks=allowed_networks,
                    timeout_seconds=timeout_seconds,
                    max_output_bytes=max_output_bytes,
                    resolver=self.resolver,
                )
            except ExecutionPolicyError:
                raise
            except socket.timeout:
                return {
                    "success": False, "timed_out": True, "exit_status": 124,
                    "worker_id": "lab-runner", "runner_version": RUNNER_VERSION,
                    "stdout": "", "stderr": "connection_timeout", "diagnostics": {"error": "timeout"},
                    "verification_criteria_met": False, "reproducible": False, "contradictory": False,
                }
            except OSError as exc:
                return {
                    "success": False, "timed_out": False, "exit_status": 1,
                    "worker_id": "lab-runner", "runner_version": RUNNER_VERSION,
                    "stdout": "", "stderr": f"network_error:{type(exc).__name__}",
                    "diagnostics": {"error": type(exc).__name__},
                    "verification_criteria_met": False, "reproducible": False, "contradictory": False,
                }
            stdout = json.dumps(raw.get("diagnostics") or {}, sort_keys=True)[:max_output_bytes]
            return {
                "success": bool(raw.get("success")),
                "timed_out": False,
                "exit_status": int(raw.get("exit_status", 0)),
                "worker_id": str(raw.get("worker_id") or "lab-runner"),
                "runner_version": str(raw.get("runner_version") or RUNNER_VERSION),
                "stdout": stdout,
                "stderr": str(raw.get("stderr") or "")[:512],
                "diagnostics": raw.get("diagnostics") or {},
                "verification_criteria_met": bool(raw.get("verification_criteria_met", False)),
                "reproducible": bool(raw.get("reproducible", True)),
                "contradictory": bool(raw.get("contradictory", False)),
            }

        diagnostics = {
            "mode": "controlled_dry_run",
            "operation": operation,
            "target_host": target["host_identifier"],
            "target_port": target.get("port"),
            "protocol": target.get("protocol"),
            "parameters": parameters,
            "note": "No destructive or active network exploitation executed in default safe mode.",
        }
        return {
            "success": True, "timed_out": False, "exit_status": 0,
            "worker_id": "research-dryrun-01", "runner_version": RUNNER_VERSION,
            "stdout": json.dumps(diagnostics, sort_keys=True)[:max_output_bytes],
            "stderr": "", "diagnostics": diagnostics,
            "verification_criteria_met": False, "reproducible": False, "contradictory": False,
        }
