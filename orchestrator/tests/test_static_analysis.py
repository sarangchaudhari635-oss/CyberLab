import hashlib
import json
import os
import socket
import sqlite3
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

from orchestrator import analysis_store, challenge_intake, docker_adapter, worker_controller
from orchestrator.app import database, main

TEST_TOKEN = "unit-test-analysis-token"
VALID_UID = "chal-abcdef012345"


def _make_completed(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(
        args=["docker"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def _running_health():
    return _make_completed(stdout=json.dumps({"Status": "running", "Running": True}))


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


class StaticAnalysisAdapterUnitTests(unittest.TestCase):
    def test_embedded_container_scripts_compile(self):
        for name, script in (
            ("_FIXED_ENV_TEST_SCRIPT", docker_adapter._FIXED_ENV_TEST_SCRIPT),
            ("_BASIC_INSPECTION_SCRIPT", docker_adapter._BASIC_INSPECTION_SCRIPT),
            ("_STRING_EXTRACTION_SCRIPT", docker_adapter._STRING_EXTRACTION_SCRIPT),
            ("_IMAGE_ANALYSIS_SCRIPT", docker_adapter._IMAGE_ANALYSIS_SCRIPT),
            ("_BINARY_ANALYSIS_SCRIPT", docker_adapter._BINARY_ANALYSIS_SCRIPT),
            ("_ARCHIVE_INSPECTION_SCRIPT", docker_adapter._ARCHIVE_INSPECTION_SCRIPT),
        ):
            compile(script, name, "exec")

    def test_all_five_profiles_succeed_with_fixed_safe_invocation(self):
        cases = [
            (
                "challenge_basic_inspection",
                lambda: docker_adapter.analyze_basic_inspection(VALID_UID, "sample.bin"),
                {
                    "file_size": 128,
                    "sha256": "a" * 64,
                    "magic_hex": "7f454c46",
                    "mode_octal": "0o644",
                    "file_tool_available": True,
                    "file_description": "ELF 64-bit LSB executable",
                    "mime_type": "application/x-executable",
                },
            ),
            (
                "challenge_string_extraction",
                lambda: docker_adapter.analyze_string_extraction(VALID_UID, "sample.bin", min_length=6),
                {
                    "tool": "strings",
                    "min_length": 6,
                    "total_found": 2,
                    "returned_count": 2,
                    "truncated": False,
                    "strings": ["hello_ctf", "flag_hint"],
                },
            ),
            (
                "challenge_image_analysis",
                lambda: docker_adapter.analyze_image_analysis(VALID_UID, "pic.png"),
                {
                    "pil_available": True,
                    "exiftool_available": True,
                    "pngcheck_available": True,
                    "is_image": True,
                    "format": "PNG",
                    "mode": "RGB",
                    "width": 64,
                    "height": 64,
                    "exif": {},
                    "exiftool": {"ImageWidth": "64"},
                    "pngcheck_ok": True,
                },
            ),
            (
                "challenge_binary_analysis",
                lambda: docker_adapter.analyze_binary_analysis(VALID_UID, "prog.elf"),
                {
                    "format": "elf",
                    "architecture": "x64",
                    "bits": 64,
                    "endianness": "little",
                    "entry_point": "0x1000",
                    "file_description": "ELF 64-bit",
                    "sections": [{"name": ".text", "size": 256, "type": "SHT_PROGBITS"}],
                    "imports": ["libc.so.6"],
                    "strings_sample": ["main"],
                    "tools": {"file": True, "elftools": True, "strings": True},
                },
            ),
            (
                "challenge_archive_inspection",
                lambda: docker_adapter.analyze_archive_inspection(VALID_UID, "pack.zip"),
                {
                    "archive_type": "zip",
                    "entry_count": 1,
                    "total_compressed": 12,
                    "total_uncompressed": 18,
                    "entries": [{"name": "a.txt", "size": 18, "compressed_size": 12, "ratio": 1.5, "is_dir": False, "is_symlink": False}],
                    "entries_truncated": False,
                    "suspicious_entries": [],
                    "nested_archives": [],
                    "exceeds_entry_limit": False,
                    "exceeds_size_limit": False,
                    "exceeds_ratio_limit": False,
                },
            ),
        ]

        for op_name, fn, payload in cases:
            with (
                mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
                mock.patch.object(
                    docker_adapter.subprocess,
                    "run",
                    side_effect=[_running_health(), _make_completed(stdout=json.dumps(payload))],
                ) as mock_run,
            ):
                res = fn()

            self.assertTrue(res["success"], (op_name, res))
            self.assertEqual(res["operation"], op_name)
            self.assertEqual(res["container"], "ctf-worker")
            exec_args, exec_kwargs = mock_run.call_args_list[1]
            self.assertEqual(exec_args[0][:4], ["/usr/bin/docker", "exec", "ctf-worker", "python3"])
            self.assertEqual(exec_args[0][4], "-I")
            self.assertIs(exec_kwargs["shell"], False)
            self.assertEqual(exec_kwargs["stdin"], subprocess.DEVNULL)

    def test_invalid_paths_and_traversal_rejected_before_docker(self):
        for bad_path in (
            "../secret.txt",
            "sub/../../secret.txt",
            "/etc/passwd",
            r"C:\Windows\win.ini",
            r"sub\file.txt",
            "bad\x00name",
            "",
        ):
            with mock.patch.object(docker_adapter.subprocess, "run") as mock_run:
                res = docker_adapter.analyze_basic_inspection(VALID_UID, bad_path)
            self.assertFalse(res["success"])
            self.assertEqual(res["error_category"], "invalid_path")
            mock_run.assert_not_called()

        with mock.patch.object(docker_adapter.subprocess, "run") as mock_run:
            res = docker_adapter.analyze_basic_inspection("../not-a-uid", "a.txt")
        self.assertFalse(res["success"])
        self.assertEqual(res["error_category"], "invalid_path")
        mock_run.assert_not_called()

    def test_invalid_min_string_length_rejected(self):
        for bad_len in (0, 3, 65, True, "6"):
            res = docker_adapter.analyze_string_extraction(VALID_UID, "a.txt", min_length=bad_len)
            self.assertFalse(res["success"])
            self.assertEqual(res["error_category"], "invalid_parameter")

    def test_missing_file_tool_unavailable_timeout_failure_and_output_limit(self):
        # Missing file
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                side_effect=[
                    _running_health(),
                    _make_completed(returncode=2, stdout=json.dumps({"_error": "invalid_target_path"})),
                ],
            ),
        ):
            res = docker_adapter.analyze_basic_inspection(VALID_UID, "missing.bin")
        self.assertEqual(res["error_category"], "file_not_found")

        # Tool unavailable
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                side_effect=[
                    _running_health(),
                    _make_completed(returncode=3, stdout=json.dumps({"_error": "tool_unavailable", "tool": "strings"})),
                ],
            ),
        ):
            res = docker_adapter.analyze_string_extraction(VALID_UID, "a.bin")
        self.assertEqual(res["error_category"], "tool_unavailable")

        # Timeout
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                side_effect=[_running_health(), subprocess.TimeoutExpired(cmd=["docker"], timeout=20)],
            ),
        ):
            res = docker_adapter.analyze_binary_analysis(VALID_UID, "a.elf")
        self.assertEqual(res["error_category"], "timeout")

        # Docker CLI failure
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                side_effect=[_running_health(), _make_completed(returncode=1, stderr="boom")],
            ),
        ):
            res = docker_adapter.analyze_image_analysis(VALID_UID, "a.png")
        self.assertEqual(res["error_category"], "docker_command_failed")

        # Output size limit
        oversized = "X" * (docker_adapter.MAX_ANALYSIS_OUTPUT_BYTES + 10)
        with (
            mock.patch.object(docker_adapter.shutil, "which", return_value="/usr/bin/docker"),
            mock.patch.object(
                docker_adapter.subprocess,
                "run",
                side_effect=[_running_health(), _make_completed(stdout=oversized)],
            ),
        ):
            res = docker_adapter.analyze_string_extraction(VALID_UID, "a.bin")
        self.assertEqual(res["error_category"], "output_too_large")

    def test_artifact_truncation_hashing_and_workspace_isolation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            big_bytes = b"A" * (analysis_store.MAX_ARTIFACT_BYTES + 500)
            art = analysis_store.write_analysis_artifact(
                challenge_uid=VALID_UID,
                analysis_id=7,
                artifact_type="strings",
                filename="strings.txt",
                content_bytes=big_bytes,
                project_root=root,
            )
            expected_bytes = big_bytes[: analysis_store.MAX_ARTIFACT_BYTES]
            self.assertEqual(art["file_size"], len(expected_bytes))
            self.assertEqual(art["sha256"], hashlib.sha256(expected_bytes).hexdigest())
            self.assertEqual(
                art["relative_path"],
                f"workspace/challenges/{VALID_UID}/analysis/7/strings.txt",
            )
            self.assertNotIn(str(root), art["relative_path"])

            # Traversal filename blocked.
            with self.assertRaises(ValueError):
                analysis_store.write_analysis_artifact(
                    challenge_uid=VALID_UID,
                    analysis_id=7,
                    artifact_type="strings",
                    filename="../escape.txt",
                    content_bytes=b"x",
                    project_root=root,
                )


class StaticAnalysisApiAndPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name) / "project"
        self.root.mkdir(parents=True)
        self.db_path = self.root / "tasks.db"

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

    def _register_file(self, filename: str, content: bytes, category: str = "general") -> dict:
        src = Path(self.tmpdir.name) / filename
        src.write_bytes(content)
        return challenge_intake.register_challenge(
            src,
            name=filename,
            category=category,
            project_root=self.root,
            db_path=self.db_path,
        )

    def test_end_to_end_analysis_persistence_artifacts_and_validation(self):
        c1 = self._register_file("sample.bin", b"\x7fELFhello_ctf_world\x00", category="reverse")
        c2 = self._register_file("other.txt", b"different challenge", category="crypto")

        # Unsupported operation -> 400
        status, _ = _http_json(
            self.base_url,
            "POST",
            f"/challenges/{c1['id']}/analyses",
            {"operation": "shell_exec", "relative_path": "sample.bin"},
        )
        self.assertEqual(status, 400)

        # Missing challenge -> 404
        status, _ = _http_json(
            self.base_url,
            "POST",
            "/challenges/99999/analyses",
            {"operation": "challenge_basic_inspection", "relative_path": "sample.bin"},
        )
        self.assertEqual(status, 404)

        # Path traversal -> 400
        status, _ = _http_json(
            self.base_url,
            "POST",
            f"/challenges/{c1['id']}/analyses",
            {"operation": "challenge_basic_inspection", "relative_path": "../other.txt"},
        )
        self.assertEqual(status, 400)

        # Cross-challenge file reference blocked -> 404
        status, _ = _http_json(
            self.base_url,
            "POST",
            f"/challenges/{c1['id']}/analyses",
            {"operation": "challenge_basic_inspection", "relative_path": "other.txt"},
        )
        self.assertEqual(status, 404)

        # Valid analysis queued
        status, queued = _http_json(
            self.base_url,
            "POST",
            f"/challenges/{c1['id']}/analyses",
            {
                "operation": "challenge_string_extraction",
                "relative_path": "sample.bin",
                "min_string_length": 5,
            },
        )
        self.assertEqual(status, 200)
        analysis_id = queued["analysis_id"]
        self.assertEqual(queued["status"], "queued")

        mocked_result = {
            "operation": "challenge_string_extraction",
            "success": True,
            "container": "ctf-worker",
            "duration_ms": 21,
            "diagnostics": {
                "tool": "strings",
                "min_length": 5,
                "total_found": 1,
                "returned_count": 1,
                "truncated": False,
                "strings": ["hello_ctf_world"],
                "target_relative_path": "sample.bin",
            },
            "error_category": None,
        }

        with (
            mock.patch.object(analysis_store, "PROJECT_ROOT", self.root),
            mock.patch.object(worker_controller, "API_BASE", self.base_url),
            mock.patch.object(worker_controller, "WORKER_ID", "worker-1"),
            mock.patch.object(worker_controller, "WORKER_API_TOKEN", TEST_TOKEN),
            mock.patch.object(
                worker_controller,
                "analyze_string_extraction",
                return_value=mocked_result,
            ),
        ):
            rc = worker_controller.main()
        self.assertEqual(rc, 0)

        # Check analysis runs listing, detail, artifacts, and single artifact metadata.
        status, runs = _http_json(self.base_url, "GET", f"/challenges/{c1['id']}/analyses")
        self.assertEqual(status, 200)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["status"], "completed")

        status, detail = _http_json(self.base_url, "GET", f"/analyses/{analysis_id}")
        self.assertEqual(status, 200)
        self.assertEqual(detail["status"], "completed")
        self.assertEqual(detail["summary"]["diagnostics"]["strings"], ["hello_ctf_world"])
        self.assertEqual(len(detail["artifacts"]), 1)
        self.assertNotIn(str(self.root), json.dumps(detail))

        art = detail["artifacts"][0]
        artifact_file = self.root / art["relative_path"]
        self.assertTrue(artifact_file.exists())
        self.assertEqual(art["sha256"], hashlib.sha256(artifact_file.read_bytes()).hexdigest())

        status, arts = _http_json(self.base_url, "GET", f"/analyses/{analysis_id}/artifacts")
        self.assertEqual(status, 200)
        self.assertEqual(len(arts), 1)

        status, single = _http_json(self.base_url, "GET", f"/artifacts/{art['id']}")
        self.assertEqual(status, 200)
        self.assertEqual(single["artifact_type"], "strings")

        # Failed analysis run updates analysis_runs to failed.
        status, failed_q = _http_json(
            self.base_url,
            "POST",
            f"/challenges/{c2['id']}/analyses",
            {"operation": "challenge_basic_inspection", "relative_path": "other.txt"},
        )
        self.assertEqual(status, 200)
        with (
            mock.patch.object(analysis_store, "PROJECT_ROOT", self.root),
            mock.patch.object(worker_controller, "API_BASE", self.base_url),
            mock.patch.object(worker_controller, "WORKER_ID", "worker-1"),
            mock.patch.object(worker_controller, "WORKER_API_TOKEN", TEST_TOKEN),
            mock.patch.object(
                worker_controller,
                "analyze_basic_inspection",
                return_value={
                    "operation": "challenge_basic_inspection",
                    "success": False,
                    "container": "ctf-worker",
                    "duration_ms": 5,
                    "diagnostics": {"message": "Container stopped"},
                    "error_category": "container_not_running",
                },
            ),
        ):
            rc_fail = worker_controller.main()
        self.assertEqual(rc_fail, 1)

        status, fail_detail = _http_json(self.base_url, "GET", f"/analyses/{failed_q['analysis_id']}")
        self.assertEqual(status, 200)
        self.assertEqual(fail_detail["status"], "failed")
        self.assertIn("container_not_running", fail_detail["error"])

    def test_migration_adds_analysis_tables_idempotently(self):
        legacy_db = Path(self.tmpdir.name) / "legacy.db"
        database.initialize_database(legacy_db)
        with database.get_connection(legacy_db) as conn:
            conn.execute("DROP TABLE analysis_artifacts")
            conn.execute("DROP TABLE analysis_runs")
            conn.execute(
                "INSERT INTO tasks (name, category, operation) VALUES (?, ?, ?)",
                ("Old task", "general", "self_test"),
            )
            conn.commit()

        database.initialize_database(legacy_db)
        database.initialize_database(legacy_db)

        with database.get_connection(legacy_db) as conn:
            tables = {
                r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
            self.assertIn("analysis_runs", tables)
            self.assertIn("analysis_artifacts", tables)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
