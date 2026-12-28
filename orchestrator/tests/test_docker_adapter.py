import inspect
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import uvicorn

ORCHESTRATOR_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = ORCHESTRATOR_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from orchestrator import docker_adapter, worker_controller
from orchestrator.app import database, main

TEST_TOKEN = "unit-test-docker-token"


def _valid_env_payload(**overrides) -> dict:
    payload = {
        "python_version": "3.12.9",
        "effective_uid": 1000,
        "non_root": True,
        "workspace_accessible": True,
        "challenges_accessible": True,
        "tools": {t: True for t in docker_adapter.EXPECTED_TOOLS},
        "python_packages": {p: True for p in docker_adapter.EXPECTED_PYTHON_PACKAGES},
    }
    payload.update(overrides)
    return payload


def _make_completed(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(
        args=["docker"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _http_json(base_url: str, method: str, path: str, payload=None, headers=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    request = Request(base_url + path, data=data, headers=req_headers, method=method)
    try:
        with urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class DockerAdapterUnitTests(unittest.TestCase):
    def test_health_check_container_running_uses_fixed_safe_invocation(self):
        state_json = json.dumps(
            {
                "Status": "running",
                "Running": True,
                "OOMKilled": False,
                "ExitCode": 0,
                "ExtraSecret": "must-not-appear",
            }
        )
        with (
            mock.patch.dict(
                os.environ,
                {"PATH": "/usr/bin:/bin", "WORKER_API_TOKEN": "super-secret-value"},
                clear=True,
            ),
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                return_value=_make_completed(stdout=state_json),
            ) as mock_run,
        ):
            result = docker_adapter.check_worker_health()

        self.assertTrue(result["success"])
        self.assertEqual(result["operation"], "worker_health_check")
        self.assertEqual(result["container"], "ctf-worker")
        self.assertIsNone(result["error_category"])
        self.assertEqual(result["diagnostics"]["status"], "running")
        self.assertTrue(result["diagnostics"]["running"])
        self.assertNotIn("ExtraSecret", json.dumps(result))
        self.assertNotIn("must-not-appear", json.dumps(result))
        self.assertIsInstance(result["duration_ms"], int)

        args, kwargs = mock_run.call_args
        self.assertEqual(
            args[0],
            ["/usr/bin/docker", "inspect", "--format", "{{json .State}}", "ctf-worker"],
        )
        self.assertIs(kwargs["shell"], False)
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["timeout"], docker_adapter.HEALTH_CHECK_TIMEOUT_SECONDS)
        self.assertNotIn("WORKER_API_TOKEN", kwargs["env"])

    def test_health_check_container_stopped(self):
        state_json = json.dumps({"Status": "exited", "Running": False, "ExitCode": 0})
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                return_value=_make_completed(stdout=state_json),
            ),
        ):
            result = docker_adapter.check_worker_health()

        self.assertFalse(result["success"])
        self.assertEqual(result["error_category"], "container_not_running")
        self.assertEqual(result["diagnostics"]["status"], "exited")
        self.assertFalse(result["diagnostics"]["running"])

    def test_docker_cli_unavailable(self):
        with mock.patch.object(docker_adapter.shutil, "which", return_value=None):
            health = docker_adapter.check_worker_health()
            env_test = docker_adapter.run_worker_environment_test()

        for res, expected_op in (
            (health, "worker_health_check"),
            (env_test, "worker_environment_test"),
        ):
            self.assertFalse(res["success"])
            self.assertEqual(res["operation"], expected_op)
            self.assertEqual(res["error_category"], "docker_unavailable")

    def test_docker_command_timeout(self):
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["docker"], timeout=5),
            ),
        ):
            health = docker_adapter.check_worker_health()

        self.assertFalse(health["success"])
        self.assertEqual(health["error_category"], "timeout")

        running_state = _make_completed(
            stdout=json.dumps({"Status": "running", "Running": True})
        )
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                side_effect=[
                    running_state,
                    subprocess.TimeoutExpired(cmd=["docker"], timeout=15),
                ],
            ),
        ):
            env_test = docker_adapter.run_worker_environment_test()

        self.assertFalse(env_test["success"])
        self.assertEqual(env_test["error_category"], "timeout")

    def test_docker_command_failure_and_stderr_redaction(self):
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                return_value=_make_completed(
                    returncode=1,
                    stderr="Error response from daemon: No such object: ctf-worker secret=XYZ",
                ),
            ),
        ):
            missing = docker_adapter.check_worker_health()

        self.assertFalse(missing["success"])
        self.assertEqual(missing["error_category"], "container_not_found")
        self.assertNotIn("secret=XYZ", json.dumps(missing))

        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                return_value=_make_completed(
                    returncode=1,
                    stderr="internal error leaking TOKEN=topsecret /home/host",
                ),
            ),
        ):
            failed = docker_adapter.check_worker_health()

        self.assertFalse(failed["success"])
        self.assertEqual(failed["error_category"], "docker_command_failed")
        self.assertNotIn("topsecret", json.dumps(failed))
        self.assertNotIn("/home/host", json.dumps(failed))

    def test_unexpected_output_rejected(self):
        running_state = _make_completed(
            stdout=json.dumps({"Status": "running", "Running": True})
        )
        for bad_stdout in (
            "not json at all",
            json.dumps(["a", "list"]),
            json.dumps({"python_version": "3.12"}),
            json.dumps(_valid_env_payload(tools={"file": "yes"})),
        ):
            with (
                mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
                mock.patch.object(
                    docker_adapter.subprocess,
                    "run",
                    side_effect=[running_state, _make_completed(stdout=bad_stdout)],
                ),
            ):
                result = docker_adapter.run_worker_environment_test()
            self.assertFalse(result["success"])
            self.assertEqual(result["error_category"], "unexpected_output")

    def test_environment_test_running_validates_argv_and_rejects_root(self):
        running_state = _make_completed(
            stdout=json.dumps({"Status": "running", "Running": True})
        )
        env_stdout = json.dumps(_valid_env_payload(extra_host_info="/secret/path"))
        with (
            mock.patch.dict(
                os.environ,
                {"PATH": "/usr/bin:/bin", "WORKER_API_TOKEN": "do-not-pass"},
                clear=True,
            ),
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                side_effect=[running_state, _make_completed(stdout=env_stdout)],
            ) as mock_run,
        ):
            result = docker_adapter.run_worker_environment_test()

        self.assertTrue(result["success"])
        self.assertEqual(result["operation"], "worker_environment_test")
        self.assertEqual(result["container"], "ctf-worker")
        self.assertTrue(result["diagnostics"]["non_root"])
        self.assertNotIn("extra_host_info", json.dumps(result))
        self.assertNotIn("/secret/path", json.dumps(result))

        exec_args, exec_kwargs = mock_run.call_args_list[1]
        self.assertEqual(exec_args[0][:5], ["/usr/bin/docker", "exec", "ctf-worker", "python3", "-I"])
        self.assertEqual(exec_args[0][5], "-c")
        self.assertEqual(exec_args[0][6], docker_adapter._FIXED_ENV_TEST_SCRIPT)
        self.assertIs(exec_kwargs["shell"], False)
        self.assertEqual(exec_kwargs["timeout"], docker_adapter.ENV_TEST_TIMEOUT_SECONDS)
        self.assertNotIn("WORKER_API_TOKEN", exec_kwargs["env"])

        # Root execution must fail security check.
        root_stdout = json.dumps(_valid_env_payload(effective_uid=0, non_root=False))
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                side_effect=[running_state, _make_completed(stdout=root_stdout)],
            ),
        ):
            root_result = docker_adapter.run_worker_environment_test()
        self.assertFalse(root_result["success"])
        self.assertEqual(root_result["error_category"], "security_check_failed")

    def test_output_size_limits_enforced(self):
        oversized = "A" * (docker_adapter.MAX_OUTPUT_BYTES + 10)
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                return_value=_make_completed(stdout=oversized),
            ),
        ):
            health = docker_adapter.check_worker_health()
        self.assertFalse(health["success"])
        self.assertEqual(health["error_category"], "output_too_large")

        running_state = _make_completed(
            stdout=json.dumps({"Status": "running", "Running": True})
        )
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                side_effect=[running_state, _make_completed(stdout=oversized)],
            ),
        ):
            env_test = docker_adapter.run_worker_environment_test()
        self.assertFalse(env_test["success"])
        self.assertEqual(env_test["error_category"], "output_too_large")

        huge_result = {
            "operation": "worker_environment_test",
            "success": True,
            "duration_ms": 12,
            "diagnostics": {"blob": "B" * 10000},
        }
        bounded = docker_adapter.format_bounded_result(huge_result, max_chars=500)
        self.assertLessEqual(len(bounded), 500)
        parsed = json.loads(bounded)
        self.assertEqual(parsed["error_category"], "output_too_large")
        self.assertTrue(parsed["diagnostics"]["truncated"])

    def test_fixed_container_identity_and_api_separation(self):
        self.assertEqual(docker_adapter.CONTAINER_NAME, "ctf-worker")
        self.assertEqual(len(inspect.signature(docker_adapter.check_worker_health).parameters), 0)
        self.assertEqual(
            len(inspect.signature(docker_adapter.run_worker_environment_test).parameters), 0
        )
        # Ensure the FastAPI orchestrator module never imports Docker tooling.
        self.assertNotIn("docker_adapter", vars(main))
        self.assertNotIn("subprocess", vars(main))


class DockerControllerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "docker_test.db"
        self.orig_db_path = database.DB_PATH
        database.DB_PATH = self.db_path
        database.initialize_database(self.db_path)

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "WORKER_API_TOKEN": TEST_TOKEN,
                "WORKER_ID": "worker-1",
                "TASK_LEASE_SECONDS": "60",
                "MAX_TASK_ATTEMPTS": "3",
            },
            clear=False,
        )
        self.env_patch.start()

        self.port = _find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(main.app, host="127.0.0.1", port=self.port, log_level="error")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()

        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                status, _ = _http_json(self.base_url, "GET", "/health")
                if status == 200:
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("Test uvicorn server did not start in time")

    def tearDown(self):
        self.server.should_exit = True
        self.thread.join(timeout=5)
        self.env_patch.stop()
        database.DB_PATH = self.orig_db_path
        self.tmpdir.cleanup()

    def _create_task(self, operation: str) -> int:
        status, body = _http_json(
            self.base_url,
            "POST",
            "/tasks",
            {"name": f"Test {operation}", "category": "general", "operation": operation},
        )
        self.assertEqual(status, 200, body)
        return body["id"]

    def _get_task(self, task_id: int) -> dict:
        with database.get_connection(self.db_path) as conn:
            return dict(conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone())

    def test_controller_completes_health_check_and_env_test_and_self_test(self):
        with (
            mock.patch.object(worker_controller, "API_BASE", self.base_url),
            mock.patch.object(worker_controller, "WORKER_ID", "worker-1"),
            mock.patch.object(worker_controller, "WORKER_API_TOKEN", TEST_TOKEN),
        ):
            # self_test remains unchanged.
            st_id = self._create_task("self_test")
            self.assertEqual(worker_controller.main(), 0)
            st_row = self._get_task(st_id)
            self.assertEqual(st_row["status"], "completed")
            self.assertIn("Controller self-test passed", st_row["result"])

            # worker_health_check success.
            hc_id = self._create_task("worker_health_check")
            with mock.patch.object(
                worker_controller,
                "check_worker_health",
                return_value={
                    "operation": "worker_health_check",
                    "success": True,
                    "container": "ctf-worker",
                    "duration_ms": 14,
                    "diagnostics": {"status": "running", "running": True},
                    "error_category": None,
                },
            ):
                self.assertEqual(worker_controller.main(), 0)
            hc_row = self._get_task(hc_id)
            self.assertEqual(hc_row["status"], "completed")
            hc_result = json.loads(hc_row["result"])
            self.assertEqual(hc_result["operation"], "worker_health_check")
            self.assertTrue(hc_result["success"])
            self.assertEqual(hc_result["container"], "ctf-worker")

            # worker_environment_test success.
            et_id = self._create_task("worker_environment_test")
            with mock.patch.object(
                worker_controller,
                "run_worker_environment_test",
                return_value={
                    "operation": "worker_environment_test",
                    "success": True,
                    "container": "ctf-worker",
                    "duration_ms": 42,
                    "diagnostics": _valid_env_payload(),
                    "error_category": None,
                },
            ):
                self.assertEqual(worker_controller.main(), 0)
            et_row = self._get_task(et_id)
            self.assertEqual(et_row["status"], "completed")
            et_result = json.loads(et_row["result"])
            self.assertEqual(et_result["operation"], "worker_environment_test")
            self.assertTrue(et_result["success"])

    def test_controller_reports_failure_when_worker_stopped(self):
        hc_id = self._create_task("worker_health_check")
        with (
            mock.patch.object(worker_controller, "API_BASE", self.base_url),
            mock.patch.object(worker_controller, "WORKER_ID", "worker-1"),
            mock.patch.object(worker_controller, "WORKER_API_TOKEN", TEST_TOKEN),
            mock.patch.object(
                worker_controller,
                "check_worker_health",
                return_value={
                    "operation": "worker_health_check",
                    "success": False,
                    "container": "ctf-worker",
                    "duration_ms": 9,
                    "diagnostics": {"status": "exited", "running": False},
                    "error_category": "container_not_running",
                },
            ),
        ):
            self.assertEqual(worker_controller.main(), 1)

        row = self._get_task(hc_id)
        self.assertEqual(row["status"], "failed")
        err_payload = json.loads(row["error"])
        self.assertEqual(err_payload["error_category"], "container_not_running")
        self.assertFalse(err_payload["success"])

    def test_api_rejects_unsupported_docker_operations(self):
        status, _ = _http_json(
            self.base_url,
            "POST",
            "/tasks",
            {"name": "Bad op", "category": "general", "operation": "docker_exec"},
        )
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
