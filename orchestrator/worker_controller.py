import json
import os
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from dotenv import load_dotenv

try:
    from .analysis_store import save_operation_artifact
    from .docker_adapter import (
        MAX_ERROR_CHARS,
        MAX_RESULT_CHARS,
        MIN_STRING_LENGTH_DEFAULT,
        analyze_archive_inspection,
        analyze_basic_inspection,
        analyze_binary_analysis,
        analyze_image_analysis,
        analyze_string_extraction,
        check_worker_health,
        format_bounded_result,
        run_worker_environment_test,
    )
except ImportError:
    from analysis_store import save_operation_artifact
    from docker_adapter import (
        MAX_ERROR_CHARS,
        MAX_RESULT_CHARS,
        MIN_STRING_LENGTH_DEFAULT,
        analyze_archive_inspection,
        analyze_basic_inspection,
        analyze_binary_analysis,
        analyze_image_analysis,
        analyze_string_extraction,
        check_worker_health,
        format_bounded_result,
        run_worker_environment_test,
    )

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")

API_BASE = "http://127.0.0.1:8000"
WORKER_ID = os.getenv("WORKER_ID")
WORKER_API_TOKEN = os.getenv("WORKER_API_TOKEN")

TIMEOUT_SECONDS = 10


def _run_and_package_analysis(task, result):
    """Persist artifact (if analysis_id/challenge_uid present) and format bounded outcome."""
    succeeded = result["success"]
    limit = MAX_RESULT_CHARS if succeeded else MAX_ERROR_CHARS
    formatted = format_bounded_result(result, max_chars=limit)
    artifacts = []

    if succeeded and task.get("analysis_id") and task.get("challenge_uid"):
        artifact = save_operation_artifact(
            operation=task["operation"],
            challenge_uid=task["challenge_uid"],
            analysis_id=task["analysis_id"],
            analysis_result=result,
        )
        artifacts.append(artifact)

    if succeeded:
        return True, {
            "result": formatted,
            "summary_json": formatted,
            "artifacts": artifacts,
        }
    return False, formatted


def _handle_self_test(task):
    return True, {
        "result": (
            f"Controller self-test passed for task {task['id']}. "
            "No shell commands or external processes were executed."
        )
    }


def _handle_worker_health_check(_task):
    result = check_worker_health()
    limit = MAX_RESULT_CHARS if result["success"] else MAX_ERROR_CHARS
    formatted = format_bounded_result(result, max_chars=limit)
    if result["success"]:
        return True, {"result": formatted}
    return False, formatted


def _handle_worker_environment_test(_task):
    result = run_worker_environment_test()
    limit = MAX_RESULT_CHARS if result["success"] else MAX_ERROR_CHARS
    formatted = format_bounded_result(result, max_chars=limit)
    if result["success"]:
        return True, {"result": formatted}
    return False, formatted


def _handle_challenge_basic_inspection(task):
    result = analyze_basic_inspection(
        task.get("challenge_uid", ""),
        task.get("target_relative_path", ""),
    )
    return _run_and_package_analysis(task, result)


def _handle_challenge_string_extraction(task):
    min_len = task.get("min_string_length")
    if min_len is None:
        min_len = MIN_STRING_LENGTH_DEFAULT
    result = analyze_string_extraction(
        task.get("challenge_uid", ""),
        task.get("target_relative_path", ""),
        min_length=min_len,
    )
    return _run_and_package_analysis(task, result)


def _handle_challenge_image_analysis(task):
    result = analyze_image_analysis(
        task.get("challenge_uid", ""),
        task.get("target_relative_path", ""),
    )
    return _run_and_package_analysis(task, result)


def _handle_challenge_binary_analysis(task):
    result = analyze_binary_analysis(
        task.get("challenge_uid", ""),
        task.get("target_relative_path", ""),
    )
    return _run_and_package_analysis(task, result)


def _handle_challenge_archive_inspection(task):
    result = analyze_archive_inspection(
        task.get("challenge_uid", ""),
        task.get("target_relative_path", ""),
    )
    return _run_and_package_analysis(task, result)


# Only explicitly implemented operations may execute.
OPERATIONS = {
    "self_test": _handle_self_test,
    "worker_health_check": _handle_worker_health_check,
    "worker_environment_test": _handle_worker_environment_test,
    "challenge_basic_inspection": _handle_challenge_basic_inspection,
    "challenge_string_extraction": _handle_challenge_string_extraction,
    "challenge_image_analysis": _handle_challenge_image_analysis,
    "challenge_binary_analysis": _handle_challenge_binary_analysis,
    "challenge_archive_inspection": _handle_challenge_archive_inspection,
}


def api_get(path):
    request = Request(API_BASE + path, method="GET")
    with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        return json.loads(response.read().decode("utf-8"))


def api_post(path, payload=None):
    body = None if payload is None else json.dumps(payload).encode("utf-8")

    request = Request(
        API_BASE + path,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Worker-Token": WORKER_API_TOKEN,
        },
        method="POST",
    )

    with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        return json.loads(response.read().decode("utf-8"))


def send_heartbeat(task_id):
    """Extend the lease for a running task owned by this worker."""
    return api_post(f"/tasks/{task_id}/heartbeat")


def report_failure(task_id, message):
    return api_post(
        f"/tasks/{task_id}/fail",
        {"error": message[:4000]},
    )


def main():
    if not WORKER_ID or not WORKER_API_TOKEN:
        print("ERROR: Worker credentials are not configured.")
        return 1

    try:
        sys_status = api_get("/system/status")
        if sys_status.get("kill_switch", {}).get("stopped"):
            reason = sys_status.get("kill_switch", {}).get("reason") or "stopped"
            print(f"Global kill switch is active ({reason}); not claiming work.")
            return 0
    except HTTPError:
        # Proceed to claim-next which enforces kill switch server-side.
        pass
    except (URLError, TimeoutError, OSError) as exc:
        print(f"ERROR: Could not query system status: {type(exc).__name__}")
        return 1

    try:
        task = api_post("/tasks/claim-next")
    except HTTPError as exc:
        if exc.code == 423:
            print("Global kill switch is active; claim rejected.")
            return 0
        if exc.code == 429:
            print("Worker concurrency limit reached; claim deferred.")
            return 0
        print(f"ERROR: Could not claim a task: HTTPError({exc.code})")
        return 1
    except (URLError, TimeoutError, OSError) as exc:
        print(f"ERROR: Could not claim a task: {type(exc).__name__}")
        return 1

    if task.get("status") == "empty":
        print("No eligible tasks in the queue.")
        return 0

    task_id = task.get("id")

    if not isinstance(task_id, int) or task.get("worker_id") != WORKER_ID:
        print("ERROR: Invalid task response or worker ownership mismatch.")
        return 1

    operation = task.get("operation")
    handler = OPERATIONS.get(operation)

    if handler is None:
        try:
            report_failure(task_id, "Operation is not supported by this controller.")
            print(f"Rejected unsupported operation on task {task_id}.")
        except Exception:
            print("ERROR: Could not report unsupported operation.")
            return 1
        return 1

    try:
        succeeded, payload = handler(task)
        if succeeded:
            response = api_post(
                f"/tasks/{task_id}/complete",
                payload,
            )
            print(
                f"Task {task_id}: {response.get('status', 'unknown')}"
            )
            return 0

        report_failure(task_id, payload)
        print(f"Task {task_id}: failed.")
        return 1

    except Exception as exc:
        error_message = f"Controller operation failed: {type(exc).__name__}"

        try:
            report_failure(task_id, error_message)
        except Exception:
            print("ERROR: Operation failed and failure report could not be submitted.")
            return 1

        print(f"Task {task_id}: failed.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
