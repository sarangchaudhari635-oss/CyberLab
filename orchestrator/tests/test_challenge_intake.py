import hashlib
import io
import json
import os
import socket
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import uvicorn

ORCHESTRATOR_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = ORCHESTRATOR_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from orchestrator import challenge_intake, challenge_intake_cli
from orchestrator.app import database, main

TEST_TOKEN = "unit-test-challenge-token"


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


def _write_zip(path: Path, entries: list[tuple[str, bytes, int | None, int | None]]):
    """Create a ZIP with optional POSIX external_attr mode and compress_type."""
    with zipfile.ZipFile(path, "w") as zf:
        for name, data, mode, comp_type in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED if comp_type is None else comp_type
            if mode is not None:
                info.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(info, data)


class ChallengeIntakeUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name) / "project"
        self.root.mkdir(parents=True)
        self.inputs = Path(self.tmpdir.name) / "inputs"
        self.inputs.mkdir(parents=True)
        self.db_path = self.root / "orchestrator" / "data" / "test.db"
        database.initialize_database(self.db_path)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _register(self, path: Path, **kwargs):
        return challenge_intake.register_challenge(
            path,
            project_root=self.root,
            db_path=self.db_path,
            **kwargs,
        )

    def test_successful_registration_and_sha256_correctness(self):
        src = self.inputs / "sample.bin"
        content = b"\x7fELF\x02\x01\x01\x00" + b"CTF-DATA" * 16
        src.write_bytes(content)
        expected_sha = hashlib.sha256(content).hexdigest()

        meta = self._register(src, name="ELF Challenge", category="reverse")

        self.assertEqual(meta["status"], "ready")
        self.assertEqual(meta["sha256"], expected_sha)
        self.assertEqual(meta["file_size"], len(content))
        self.assertEqual(meta["detected_type"], "elf")
        self.assertEqual(meta["category"], "reverse")
        self.assertTrue(meta["workspace_path"].startswith("workspace/challenges/chal-"))
        self.assertNotIn(str(self.root), meta["workspace_path"])

        ws_dir = self.root / meta["workspace_path"]
        self.assertTrue((ws_dir / "files" / "sample.bin").exists())
        self.assertTrue((ws_dir / "metadata.json").exists())
        self.assertTrue((ws_dir / "manifest.json").exists())
        self.assertTrue((ws_dir / "status.json").exists())

        manifest = json.loads((ws_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["archive_sha256"], expected_sha)
        self.assertEqual(len(manifest["files"]), 1)
        self.assertEqual(manifest["files"][0]["sha256"], expected_sha)

        orig = self.root / "challenges" / "originals" / meta["challenge_uid"] / "sample.bin"
        self.assertTrue(orig.exists())
        self.assertEqual(orig.read_bytes(), content)

        meta_snapshot = self.root / "challenges" / "metadata" / f"{meta['challenge_uid']}.json"
        self.assertTrue(meta_snapshot.exists())

    def test_duplicate_challenge_handling(self):
        src = self.inputs / "dup.txt"
        src.write_text("identical challenge payload", encoding="utf-8")

        first = self._register(src, name="First", category="crypto")
        with self.assertRaises(challenge_intake.DuplicateChallengeError) as ctx:
            self._register(src, name="Second", category="crypto")

        self.assertEqual(ctx.exception.existing_id, first["id"])
        self.assertEqual(ctx.exception.sha256, first["sha256"])

        with database.get_connection(self.db_path) as conn:
            count = conn.execute("SELECT COUNT(*) FROM challenges").fetchone()[0]
        self.assertEqual(count, 1)

    def test_file_type_detection(self):
        cases = [
            (b"PK\x03\x04rest", "zip"),
            (b"\x7fELF\x02\x01", "elf"),
            (b"MZ\x90\x00", "pe"),
            (b"%PDF-1.7\n", "pdf"),
            (b"\x89PNG\r\n\x1a\n", "png"),
            (b"\x1f\x8b\x08\x00", "gzip"),
            (b"plain ascii text\n", "text"),
            (b"\x00\x01\x02\xff\xfe", "binary"),
        ]
        for data, expected in cases:
            self.assertEqual(challenge_intake.detect_file_type_from_bytes(data), expected)

    def test_valid_zip_extraction_and_workspace_contents(self):
        archive = self.inputs / "chal.zip"
        _write_zip(
            archive,
            [
                ("readme.txt", b"Find the flag!", stat.S_IFREG | 0o755, None),
                ("notes/hint.txt", b"Check headers", stat.S_IFREG | 0o644, None),
            ],
        )

        meta = self._register(archive, name="Zip Challenge", category="forensics")
        self.assertEqual(meta["status"], "ready")
        self.assertEqual(meta["detected_type"], "zip")
        self.assertEqual(meta["file_count"], 2)

        ws_dir = self.root / meta["workspace_path"]
        readme = ws_dir / "files" / "readme.txt"
        hint = ws_dir / "files" / "notes" / "hint.txt"
        self.assertEqual(readme.read_bytes(), b"Find the flag!")
        self.assertEqual(hint.read_bytes(), b"Check headers")

        # On POSIX, extracted files must not keep executable bit.
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(readme.stat().st_mode) & 0o111, 0)

        with database.get_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT relative_path, sha256, file_size FROM challenge_files WHERE challenge_id = ? ORDER BY relative_path",
                (meta["id"],),
            ).fetchall()
        self.assertEqual([r["relative_path"] for r in rows], ["notes/hint.txt", "readme.txt"])

    def test_zip_path_traversal_rejected(self):
        for bad_name in ("../evil.txt", "sub/../../evil.txt", r"..\evil.txt"):
            archive = self.inputs / f"trav_{hashlib.sha256(bad_name.encode()).hexdigest()[:6]}.zip"
            _write_zip(archive, [(bad_name, b"pwn", None, None)])

            meta = self._register(archive, name="Traversal")
            self.assertEqual(meta["status"], "rejected")
            self.assertIsNone(meta["workspace_path"])
            self.assertIsNotNone(meta["error"])
            self.assertFalse((self.root / "workspace" / "evil.txt").exists())

    def test_zip_absolute_and_windows_drive_paths_rejected(self):
        for bad_name in ("/etc/passwd", "C:/Windows/evil.txt", r"C:\evil.txt"):
            archive = self.inputs / f"abs_{hashlib.sha256(bad_name.encode()).hexdigest()[:6]}.zip"
            _write_zip(archive, [(bad_name, b"bad", None, None)])

            meta = self._register(archive, name="Absolute path")
            self.assertEqual(meta["status"], "rejected")
            self.assertIsNone(meta["workspace_path"])

    def test_zip_symlink_rejected(self):
        archive = self.inputs / "symlink.zip"
        _write_zip(archive, [("link.txt", b"/etc/passwd", stat.S_IFLNK | 0o777, None)])

        meta = self._register(archive, name="Symlink test")
        self.assertEqual(meta["status"], "rejected")
        self.assertIn("symlink", meta["error"].lower())
        self.assertIsNone(meta["workspace_path"])

    def test_zip_excessive_size_and_compression_ratio_rejected(self):
        # 1. Exceeds max_uncompressed_bytes
        big_zip = self.inputs / "big.zip"
        _write_zip(big_zip, [("a.txt", b"A" * 4096, None, zipfile.ZIP_STORED)])
        tight_size = challenge_intake.IntakeLimits(max_uncompressed_bytes=2048)
        meta = self._register(big_zip, limits=tight_size)
        self.assertEqual(meta["status"], "rejected")
        self.assertIn("uncompressed size", meta["error"].lower())

        # 2. Suspicious compression ratio (zip bomb pattern)
        bomb_zip = self.inputs / "bomb.zip"
        _write_zip(bomb_zip, [("zeros.bin", b"\x00" * 50000, None, zipfile.ZIP_DEFLATED)])
        meta_bomb = self._register(bomb_zip)
        self.assertEqual(meta_bomb["status"], "rejected")
        self.assertIn("compression ratio", meta_bomb["error"].lower())

    def test_zip_excessive_file_count_rejected(self):
        many_zip = self.inputs / "many.zip"
        entries = [(f"f{i}.txt", b"x", None, None) for i in range(6)]
        _write_zip(many_zip, entries)
        tight_count = challenge_intake.IntakeLimits(max_zip_entries=3)

        meta = self._register(many_zip, limits=tight_count)
        self.assertEqual(meta["status"], "rejected")
        self.assertIn("maximum entry count", meta["error"].lower())

    def test_zip_duplicate_entries_rejected(self):
        # Exact duplicate
        dup1 = self.inputs / "dup1.zip"
        _write_zip(
            dup1,
            [
                ("same.txt", b"one", None, None),
                ("same.txt", b"two", None, None),
            ],
        )
        meta1 = self._register(dup1)
        self.assertEqual(meta1["status"], "rejected")
        self.assertIn("duplicate", meta1["error"].lower())

        # Case-insensitive collision
        dup2 = self.inputs / "dup2.zip"
        _write_zip(
            dup2,
            [
                ("File.txt", b"one", None, None),
                ("file.txt", b"two", None, None),
            ],
        )
        meta2 = self._register(dup2)
        self.assertEqual(meta2["status"], "rejected")
        self.assertIn("duplicate", meta2["error"].lower())

    def test_nested_archive_and_unknown_archive_handling(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as izf:
            izf.writestr("inner.txt", b"nested")
        outer = self.inputs / "nested.zip"
        _write_zip(outer, [("nested.zip", inner.getvalue(), None, None)])

        meta_nested = self._register(outer)
        self.assertEqual(meta_nested["status"], "rejected")
        self.assertIn("nested archive", meta_nested["error"].lower())

        # Unknown archive format (gzip) is preserved without auto-extraction.
        gz_file = self.inputs / "mystery.gz"
        gz_file.write_bytes(b"\x1f\x8b\x08\x00not-extracted")
        meta_gz = self._register(gz_file, category="forensics")
        self.assertEqual(meta_gz["status"], "registered")
        self.assertEqual(meta_gz["detected_type"], "gzip")
        self.assertEqual(meta_gz["file_count"], 1)

    def test_workspace_isolation(self):
        f1 = self.inputs / "shared_name_1.txt"
        f2 = self.inputs / "shared_name_2.txt"
        f1.write_text("challenge one", encoding="utf-8")
        f2.write_text("challenge two", encoding="utf-8")

        m1 = self._register(f1, name="C1")
        m2 = self._register(f2, name="C2")

        self.assertNotEqual(m1["challenge_uid"], m2["challenge_uid"])
        self.assertNotEqual(m1["workspace_path"], m2["workspace_path"])
        p1 = self.root / m1["workspace_path"] / "files" / "shared_name_1.txt"
        p2 = self.root / m2["workspace_path"] / "files" / "shared_name_2.txt"
        self.assertEqual(p1.read_text(encoding="utf-8"), "challenge one")
        self.assertEqual(p2.read_text(encoding="utf-8"), "challenge two")

    def test_invalid_challenge_inputs_rejected(self):
        missing = self.inputs / "does_not_exist.bin"
        with self.assertRaises(challenge_intake.ChallengeIntakeError):
            self._register(missing)

        big = self.inputs / "huge.bin"
        big.write_bytes(b"X" * 1024)
        with self.assertRaises(challenge_intake.ChallengeIntakeError):
            self._register(big, limits=challenge_intake.IntakeLimits(max_upload_bytes=128))

    def test_uploaded_files_are_never_executed(self):
        marker = self.root / "SHOULD_NOT_EXIST"
        py_payload = f"open({str(marker)!r}, 'w').write('EXECUTED')\n".encode("utf-8")
        sh_payload = f"#!/bin/sh\ntouch {marker}\n".encode("utf-8")

        archive = self.inputs / "exec_attempt.zip"
        _write_zip(
            archive,
            [
                ("exploit.py", py_payload, stat.S_IFREG | 0o755, None),
                ("run.sh", sh_payload, stat.S_IFREG | 0o755, None),
            ],
        )

        meta = self._register(archive, name="Non-exec check", category="reverse")
        self.assertEqual(meta["status"], "ready")
        self.assertFalse(marker.exists())

    def test_database_migration_preserves_existing_tasks(self):
        legacy_db = Path(self.tmpdir.name) / "legacy.db"
        conn = sqlite3.connect(legacy_db)
        conn.execute("""
            CREATE TABLE tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                worker_id TEXT,
                started_at DATETIME,
                finished_at DATETIME,
                result TEXT,
                error TEXT,
                operation TEXT,
                lease_expires_at DATETIME,
                attempt_count INTEGER NOT NULL DEFAULT 0
            )
        """)
        conn.execute(
            "INSERT INTO tasks (name, category, operation) VALUES (?, ?, ?)",
            ("Existing task", "crypto", "self_test"),
        )
        conn.commit()
        conn.close()

        database.initialize_database(legacy_db)
        database.initialize_database(legacy_db)

        with database.get_connection(legacy_db) as conn:
            tables = {
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
            for tbl in ("challenges", "challenge_files", "challenge_events", "tasks", "task_events"):
                self.assertIn(tbl, tables)
            task_cols = {r["name"] for r in conn.execute("PRAGMA table_info(tasks)")}
            self.assertIn("challenge_id", task_cols)
            row = conn.execute("SELECT name, challenge_id FROM tasks").fetchone()
            self.assertEqual(row["name"], "Existing task")
            self.assertIsNone(row["challenge_id"])

    def test_cli_register_list_info(self):
        src = self.inputs / "cli_chal.txt"
        src.write_text("cli challenge data", encoding="utf-8")

        with (
            mock.patch.object(challenge_intake, "PROJECT_ROOT", self.root),
            mock.patch.object(database, "DB_PATH", self.db_path),
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = challenge_intake_cli.main(
                    ["register", str(src), "--name", "CLI Chal", "--category", "web"]
                )
            self.assertEqual(rc, 0)
            reg_out = json.loads(buf.getvalue())
            cid = reg_out["id"]

            buf_list = io.StringIO()
            with redirect_stdout(buf_list):
                rc_list = challenge_intake_cli.main(["list"])
            self.assertEqual(rc_list, 0)
            self.assertEqual(len(json.loads(buf_list.getvalue())), 1)

            buf_info = io.StringIO()
            with redirect_stdout(buf_info):
                rc_info = challenge_intake_cli.main(["info", str(cid)])
            self.assertEqual(rc_info, 0)
            info_out = json.loads(buf_info.getvalue())
            self.assertEqual(info_out["challenge"]["name"], "CLI Chal")
            self.assertEqual(len(info_out["files"]), 1)


class ChallengeApiAndTaskIntegrationTests(unittest.TestCase):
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

    def test_metadata_endpoints_and_task_linking(self):
        src = Path(self.tmpdir.name) / "sample.zip"
        _write_zip(src, [("flag_hint.txt", b"hint text", None, None)])
        meta = challenge_intake.register_challenge(
            src,
            name="API Challenge",
            category="crypto",
            project_root=self.root,
            db_path=self.db_path,
        )
        cid = meta["id"]

        # Rejected challenge for negative task-link test
        bad_zip = Path(self.tmpdir.name) / "bad.zip"
        _write_zip(bad_zip, [("../escape.txt", b"x", None, None)])
        bad_meta = challenge_intake.register_challenge(
            bad_zip,
            name="Rejected Challenge",
            project_root=self.root,
            db_path=self.db_path,
        )

        # GET /challenges
        status, items = _http_json(self.base_url, "GET", "/challenges")
        self.assertEqual(status, 200)
        self.assertEqual(len(items), 2)
        self.assertNotIn(str(self.root), json.dumps(items))

        # GET /challenges/{id}
        status, detail = _http_json(self.base_url, "GET", f"/challenges/{cid}")
        self.assertEqual(status, 200)
        self.assertEqual(detail["sha256"], meta["sha256"])
        self.assertEqual(detail["status"], "ready")

        # GET /challenges/{id}/files
        status, files = _http_json(self.base_url, "GET", f"/challenges/{cid}/files")
        self.assertEqual(status, 200)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0]["relative_path"], "flag_hint.txt")

        # GET /challenges/{id}/status
        status, st = _http_json(self.base_url, "GET", f"/challenges/{cid}/status")
        self.assertEqual(status, 200)
        self.assertEqual(st["status"], "ready")
        self.assertEqual(st["file_count"], 1)
        self.assertGreaterEqual(len(st["events"]), 2)

        # 404 for unknown challenge
        status, _ = _http_json(self.base_url, "GET", "/challenges/99999")
        self.assertEqual(status, 404)

        # POST /tasks referencing valid challenge succeeds
        status, task = _http_json(
            self.base_url,
            "POST",
            "/tasks",
            {
                "name": "Analyze API Challenge",
                "category": "crypto",
                "operation": "self_test",
                "challenge_id": cid,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(task["challenge_id"], cid)

        # Claiming returns challenge_id cleanly
        status, claimed = _http_json(
            self.base_url,
            "POST",
            "/tasks/claim-next",
            headers={"X-Worker-Token": TEST_TOKEN},
        )
        self.assertEqual(status, 200)
        self.assertEqual(claimed["challenge_id"], cid)

        # POST /tasks referencing nonexistent challenge -> 404
        status, _ = _http_json(
            self.base_url,
            "POST",
            "/tasks",
            {
                "name": "Missing chal",
                "category": "crypto",
                "operation": "self_test",
                "challenge_id": 99999,
            },
        )
        self.assertEqual(status, 404)

        # POST /tasks referencing rejected challenge -> 409
        status, _ = _http_json(
            self.base_url,
            "POST",
            "/tasks",
            {
                "name": "Rejected chal",
                "category": "crypto",
                "operation": "self_test",
                "challenge_id": bad_meta["id"],
            },
        )
        self.assertEqual(status, 409)


if __name__ == "__main__":
    unittest.main()
