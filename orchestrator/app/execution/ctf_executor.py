"""Restricted CTF execution adapter delegating exclusively to `docker_adapter`."""

import re
from ... import docker_adapter

_CANDIDATE_FLAG_RE = re.compile(r"\b(?:CTF|FLAG|HTB|picoCTF)\{[A-Za-z0-9_!@#$%^&*+=.:-]{3,80}\}")


def _extract_candidate_flags(text: str) -> list[str]:
    return list(dict.fromkeys(_CANDIDATE_FLAG_RE.findall(text or "")))[:10]


class CTFExecutor:
    def __init__(self, adapter=None):
        self.adapter = adapter or docker_adapter

    def execute(self, *, operation: str, challenge_uid: str, parameters: dict, max_output_bytes: int) -> dict:
        rel = str(parameters["relative_path"])
        if operation == "ctf_file_metadata":
            res = self.adapter.analyze_basic_inspection(challenge_uid, rel)
        elif operation == "ctf_archive_inspection":
            res = self.adapter.analyze_archive_inspection(challenge_uid, rel)
        elif operation == "ctf_text_config_parse":
            min_len = max(4, min(64, int(parameters.get("min_length", 6))))
            res = self.adapter.analyze_string_extraction(challenge_uid, rel, min_length=min_len)
        elif operation == "ctf_binary_metadata":
            res = self.adapter.analyze_binary_analysis(challenge_uid, rel)
        elif operation == "ctf_format_identification":
            res = self.adapter.analyze_image_analysis(challenge_uid, rel)
        elif operation == "ctf_challenge_analysis":
            profile = str(parameters.get("profile") or "basic").strip().lower()
            fn_map = {
                "strings": self.adapter.analyze_string_extraction,
                "binary": self.adapter.analyze_binary_analysis,
                "image": self.adapter.analyze_image_analysis,
                "archive": self.adapter.analyze_archive_inspection,
            }
            res = fn_map.get(profile, self.adapter.analyze_basic_inspection)(challenge_uid, rel)
        elif operation == "ctf_isolated_program":
            prog = str(parameters["program_id"])
            if prog == "strings_ascii":
                res = self.adapter.analyze_string_extraction(challenge_uid, rel)
            else:
                res = self.adapter.analyze_basic_inspection(challenge_uid, rel)
        else:
            raise ValueError(f"Unsupported CTF execution operation: {operation!r}")

        stdout_text = str(res.get("diagnostics") or "")[:max_output_bytes]
        succeeded = bool(res.get("success"))
        error_category = res.get("error_category")
        return {
            "success": succeeded,
            "timed_out": error_category == "timeout",
            "exit_status": 0 if succeeded else 1,
            "worker_id": self.adapter.CONTAINER_NAME,
            "stdout": stdout_text,
            "stderr": "" if succeeded else str(error_category or "worker_error")[:512],
            "diagnostics": res.get("diagnostics") or {},
            "candidate_flags": _extract_candidate_flags(stdout_text),
            "error_category": error_category,
        }
