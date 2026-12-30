"""Single-thread persistent background scheduler for bounded workflow steps."""

import threading
from pathlib import Path
from ..database import get_connection
from .engine import WorkflowEngine


class WorkflowScheduler:
    """Claims at most one eligible step per poll interval with graceful shutdown."""

    def __init__(
        self,
        engine: WorkflowEngine,
        *,
        db_path: Path | None = None,
        poll_interval_seconds: float = 1.0,
        worker_id: str = "wf-scheduler-01",
    ):
        self.engine = engine
        self.db_path = db_path
        self.poll_interval_seconds = max(0.05, poll_interval_seconds)
        self.worker_id = worker_id
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="workflow-scheduler", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def run_once(self) -> dict | None:
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            result = self.engine.tick(conn, worker_id=self.worker_id)
            conn.commit()
            return result

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                outcome = self.run_once()
            except Exception:
                outcome = None
            if outcome is None:
                self._stop_event.wait(self.poll_interval_seconds)
