import hashlib
import json
import os
import socket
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

from orchestrator import kill_switch
from orchestrator.app import database, main
from orchestrator.app.knowledge import (
    KnowledgeConflictError,
    KnowledgeSecurityError,
    KnowledgeService,
    KnowledgeValidationError,
)
from orchestrator.app.knowledge.markdown_store import MarkdownVaultStore
from orchestrator.app.knowledge.metadata import parse_markdown, render_markdown
from orchestrator.app.knowledge.models import KnowledgeCreateRequest, KnowledgeLinkInput, KnowledgeUpdateRequest

TEST_OPERATOR_TOKEN = "unit-test-knowledge-op-token"
TEST_WORKER_TOKEN = "unit-test-knowledge-wk-token"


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


class KnowledgeCoreTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.vault_root = Path(self.tmpdir.name) / "AI Ecosystem"
        self.vault_root.mkdir(parents=True)
        self.db_path = Path(self.tmpdir.name) / "knowledge.db"
        database.initialize_database(self.db_path)
        self.service = KnowledgeService(vault_root=self.vault_root, db_path=self.db_path)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_frontmatter_roundtrip(self):
        fm = {
            "record_id": "k-ctf-0123456789ab",
            "record_type": "ctf_challenge",
            "title": 'Test: "Quoted" Note',
            "status": "proposed",
            "version": 1,
            "verified": False,
            "confidence": 0.75,
            "tags": ["crypto", "rsa"],
        }
        rendered = render_markdown(fm, "# Heading\n\nBody text.")
        parsed_fm, parsed_body = parse_markdown(rendered)
        self.assertEqual(parsed_fm, fm)
        self.assertEqual(parsed_body.strip(), "# Heading\n\nBody text.")

    def test_create_read_update_and_conflict_detection(self):
        created = self.service.create_record(
            KnowledgeCreateRequest(
                record_type="ctf_challenge",
                title="Baby RSA",
                category="crypto",
                status="proposed",
                tags=["rsa", "modular"],
                metadata={"challenge_id": 42, "verified_flag_status": "unverified"},
                body="## Notes\nInitial factoring hypothesis.",
                links=[KnowledgeLinkInput(target_type="challenge", target_id="42", relation="relates_to")],
            )
        )
        rid = created["record_id"]
        self.assertEqual(created["version"], 1)
        note_path = self.vault_root / created["relative_path"]
        self.assertTrue(note_path.exists())
        self.assertEqual(created["sha256"], hashlib.sha256(note_path.read_bytes()).hexdigest())

        fetched = self.service.get_record(rid)
        self.assertTrue(fetched["integrity_ok"])
        self.assertIn("Initial factoring hypothesis.", fetched["body"])

        updated = self.service.update_record(
            rid,
            KnowledgeUpdateRequest(
                status="verified",
                body="## Notes\nSolved via small e attack.",
                expected_version=1,
                metadata={"challenge_id": 42, "verified_flag_status": "verified"},
            ),
        )
        self.assertEqual(updated["version"], 2)
        self.assertEqual(updated["status"], "verified")

        # Stale version conflict
        with self.assertRaises(KnowledgeConflictError):
            self.service.update_record(
                rid,
                KnowledgeUpdateRequest(body="stale", expected_version=1),
            )

        # External file tampering blocks blind overwrite
        note_path.write_text("externally modified", encoding="utf-8")
        with self.assertRaises(KnowledgeConflictError):
            self.service.update_record(rid, KnowledgeUpdateRequest(body="overwrite"))

    def test_search_and_related_records(self):
        tech = self.service.create_record(
            KnowledgeCreateRequest(
                record_type="ctf_technique",
                title="Wiener Attack",
                category="crypto",
                tags=["rsa", "continued-fractions"],
                body="When d is small relative to N.",
            )
        )
        chal = self.service.create_record(
            KnowledgeCreateRequest(
                record_type="ctf_challenge",
                title="Small D Challenge",
                category="crypto",
                tags=["rsa"],
                links=[
                    KnowledgeLinkInput(target_type="knowledge_record", target_id=tech["record_id"], relation="uses_technique"),
                    KnowledgeLinkInput(target_type="task", target_id="77", relation="produced_by"),
                ],
                body="Linked to Wiener technique.",
            )
        )
        hyp = self.service.create_record(
            KnowledgeCreateRequest(
                record_type="vuln_hypothesis",
                title="DemoApp Path Check",
                category="web",
                status="proposed",
                tags=["path-traversal"],
                metadata={"product_name": "DemoApp", "product_version": "1.0"},
                links=[
                    KnowledgeLinkInput(target_type="target", target_id="5", relation="targets"),
                    KnowledgeLinkInput(target_type="task", target_id="77", relation="produced_by"),
                ],
                body="Unverified hypothesis.",
            )
        )

        # Search by category and tag
        crypto_res = self.service.search_records(category="crypto", tag="rsa")
        self.assertEqual({r["record_id"] for r in crypto_res}, {tech["record_id"], chal["record_id"]})

        # Search by entity link
        tgt_res = self.service.search_records(entity_type="target", entity_id="5")
        self.assertEqual([r["record_id"] for r in tgt_res], [hyp["record_id"]])

        # Related records find both direct link and shared task link
        related = self.service.get_related(chal["record_id"])
        by_id = {r["record_id"]: r["relation_reasons"] for r in related}
        self.assertIn(tech["record_id"], by_id)
        self.assertIn("outgoing:uses_technique", by_id[tech["record_id"]])
        self.assertIn(hyp["record_id"], by_id)
        self.assertIn("shared:task:77", by_id[hyp["record_id"]])

    def test_security_path_jail_secrets_and_hypothesis_rules(self):
        store = MarkdownVaultStore(vault_root=self.vault_root)
        for bad_path in (
            "../escape.md",
            "/etc/passwd.md",
            r"Knowledge\bad.md",
            "C:/evil.md",
            "Knowledge/../../evil.md",
            "Templates/not-writable.md",
            "Knowledge/script.py",
        ):
            with self.assertRaises(KnowledgeSecurityError, msg=bad_path):
                store._resolve_safe_path(bad_path)

        # Symlink rejected
        kdir = self.vault_root / "Knowledge"
        kdir.mkdir(parents=True, exist_ok=True)
        outside = Path(self.tmpdir.name) / "outside.md"
        outside.write_text("outside", encoding="utf-8")
        symlink = kdir / "link.md"
        os.symlink(outside, symlink)
        with self.assertRaises(KnowledgeSecurityError):
            store.read("Knowledge/link.md")

        # Secret screening rejects raw tokens / keys / forbidden metadata keys
        with self.assertRaises(KnowledgeSecurityError):
            self.service.create_record(
                KnowledgeCreateRequest(
                    record_type="knowledge_note",
                    title="Bad note",
                    body="WORKER_API_TOKEN=supersecretvalue123456",
                )
            )
        with self.assertRaises(KnowledgeSecurityError):
            self.service.create_record(
                KnowledgeCreateRequest(
                    record_type="knowledge_note",
                    title="Bad meta",
                    metadata={"api_token": "secret-value"},
                )
            )

        # Hypothesis cannot be marked confirmed directly
        with self.assertRaises(KnowledgeValidationError):
            self.service.create_record(
                KnowledgeCreateRequest(
                    record_type="vuln_hypothesis",
                    title="Premature confirmation",
                    status="confirmed",
                )
            )

        # Confirmed vuln finding requires evidence_references
        with self.assertRaises(KnowledgeValidationError):
            self.service.create_record(
                KnowledgeCreateRequest(
                    record_type="vuln_finding",
                    title="Missing evidence",
                    status="confirmed",
                )
            )

        # Confirmed vuln finding WITH evidence_references succeeds
        ok_find = self.service.create_record(
            KnowledgeCreateRequest(
                record_type="vuln_finding",
                title="Verified lab finding",
                status="confirmed",
                metadata={"evidence_references": ["artifact:12"]},
            )
        )
        self.assertEqual(ok_find["status"], "confirmed")

    def test_kill_switch_blocks_knowledge_writes(self):
        kill_switch.stop_system("pause writes", operator_id="ops", db_path=self.db_path)
        with self.assertRaises(RuntimeError):
            self.service.create_record(
                KnowledgeCreateRequest(record_type="knowledge_note", title="Blocked")
            )


class KnowledgeApiTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.vault_root = Path(self.tmpdir.name) / "AI Ecosystem"
        self.vault_root.mkdir(parents=True)
        self.db_path = Path(self.tmpdir.name) / "api.db"

        self.orig_db_path = database.DB_PATH
        self.orig_service = main.knowledge_service
        database.DB_PATH = self.db_path
        database.initialize_database(self.db_path)
        main.knowledge_service = KnowledgeService(vault_root=self.vault_root, db_path=self.db_path)

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "WORKER_API_TOKEN": TEST_WORKER_TOKEN,
                "WORKER_ID": "worker-1",
                "OPERATOR_API_TOKEN": TEST_OPERATOR_TOKEN,
                "OPERATOR_ID": "ops-tester",
                "MIN_FREE_DISK_GB": "1.0",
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
        for _ in range(50):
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
        main.knowledge_service = self.orig_service
        database.DB_PATH = self.orig_db_path
        self.tmpdir.cleanup()

    def _op(self):
        return {"X-Operator-Token": TEST_OPERATOR_TOKEN}

    def test_knowledge_endpoints_auth_crud_search_related_and_kill_switch(self):
        # Unauthenticated & worker-token writes rejected with 401
        for hdrs in ({}, {"X-Worker-Token": TEST_WORKER_TOKEN}, {"X-Operator-Token": "bad"}):
            code, _ = _http_json(
                self.base_url,
                "POST",
                "/knowledge/records",
                {"record_type": "knowledge_note", "title": "Unauthorized"},
                headers=hdrs,
            )
            self.assertEqual(code, 401)

        # Create product note + hypothesis note
        code, prod = _http_json(
            self.base_url,
            "POST",
            "/knowledge/records",
            {
                "record_type": "vuln_product",
                "title": "DemoServer 1.x",
                "category": "web",
                "tags": ["demoserver"],
                "metadata": {"product_name": "DemoServer", "product_version": "1.2"},
                "body": "Authorized lab software notes.",
            },
            headers=self._op(),
        )
        self.assertEqual(code, 200, prod)
        self.assertNotIn(str(self.vault_root), json.dumps(prod))

        code, hyp = _http_json(
            self.base_url,
            "POST",
            "/knowledge/records",
            {
                "record_type": "vuln_hypothesis",
                "title": "DemoServer Upload Check",
                "category": "web",
                "status": "proposed",
                "tags": ["upload", "demoserver"],
                "links": [{"target_type": "knowledge_record", "target_id": prod["record_id"], "relation": "relates_to"}],
                "body": "Hypothesis awaiting test plan.",
            },
            headers=self._op(),
        )
        self.assertEqual(code, 200, hyp)

        # GET list, GET detail, GET search, GET related
        code, listed = _http_json(self.base_url, "GET", "/knowledge/records?tag=demoserver")
        self.assertEqual(code, 200)
        self.assertEqual(len(listed), 2)

        code, detail = _http_json(self.base_url, "GET", f"/knowledge/records/{hyp['record_id']}")
        self.assertEqual(code, 200)
        self.assertTrue(detail["integrity_ok"])

        code, found = _http_json(self.base_url, "GET", "/knowledge/search?q=Upload&record_type=vuln_hypothesis")
        self.assertEqual(code, 200)
        self.assertEqual([r["record_id"] for r in found], [hyp["record_id"]])

        code, related = _http_json(self.base_url, "GET", f"/knowledge/related/{prod['record_id']}")
        self.assertEqual(code, 200)
        self.assertEqual([r["record_id"] for r in related], [hyp["record_id"]])

        # PATCH with version check
        code, patched = _http_json(
            self.base_url,
            "PATCH",
            f"/knowledge/records/{hyp['record_id']}",
            {"status": "planned", "expected_version": 1},
            headers=self._op(),
        )
        self.assertEqual(code, 200)
        self.assertEqual(patched["version"], 2)
        self.assertEqual(patched["status"], "planned")

        # Kill switch blocks POST/PATCH with 423
        _http_json(self.base_url, "POST", "/system/stop", {"reason": "ks test"}, headers=self._op())
        code, _ = _http_json(
            self.base_url,
            "POST",
            "/knowledge/records",
            {"record_type": "knowledge_note", "title": "Blocked"},
            headers=self._op(),
        )
        self.assertEqual(code, 423)
        code, _ = _http_json(
            self.base_url,
            "PATCH",
            f"/knowledge/records/{hyp['record_id']}",
            {"status": "approved"},
            headers=self._op(),
        )
        self.assertEqual(code, 423)
        _http_json(self.base_url, "POST", "/system/resume", {"reason": "done"}, headers=self._op())


if __name__ == "__main__":
    unittest.main()
