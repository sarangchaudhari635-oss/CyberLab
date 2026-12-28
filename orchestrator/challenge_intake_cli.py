"""Local host-side CLI for safe CTF challenge registration and inspection.

No network upload dependency (`python-multipart`) is required. Challenge files
are never executed.
"""

import argparse
import json
import sys
from pathlib import Path

try:
    from .app.database import get_connection, initialize_database
    from .challenge_intake import (
        ALLOWED_CATEGORIES,
        ChallengeIntakeError,
        DuplicateChallengeError,
        register_challenge,
    )
except ImportError:
    from app.database import get_connection, initialize_database
    from challenge_intake import (
        ALLOWED_CATEGORIES,
        ChallengeIntakeError,
        DuplicateChallengeError,
        register_challenge,
    )


def _cmd_register(args: argparse.Namespace) -> int:
    try:
        result = register_challenge(
            args.file_path,
            name=args.name,
            category=args.category,
        )
    except DuplicateChallengeError as exc:
        print(
            json.dumps(
                {
                    "error": "duplicate_challenge",
                    "message": str(exc),
                    "existing_id": exc.existing_id,
                    "sha256": exc.sha256,
                },
                indent=2,
            )
        )
        return 2
    except ChallengeIntakeError as exc:
        print(
            json.dumps(
                {"error": "intake_failed", "message": str(exc)},
                indent=2,
            )
        )
        return 1

    print(json.dumps(result, indent=2))
    return 0 if result["status"] != "rejected" else 1


def _cmd_list(_args: argparse.Namespace) -> int:
    initialize_database()
    with get_connection() as conn:
        rows = conn.execute(
            """SELECT id, challenge_uid, name, original_filename, sha256,
                      file_size, detected_type, category, status,
                      created_at, workspace_path, error
               FROM challenges
               ORDER BY id DESC"""
        ).fetchall()
    print(json.dumps([dict(r) for r in rows], indent=2))
    return 0


def _cmd_info(args: argparse.Namespace) -> int:
    initialize_database()
    with get_connection() as conn:
        challenge = conn.execute(
            """SELECT id, challenge_uid, name, original_filename, sha256,
                      file_size, detected_type, category, status,
                      created_at, workspace_path, error
               FROM challenges
               WHERE id = ?""",
            (args.challenge_id,),
        ).fetchone()
        if challenge is None:
            print(json.dumps({"error": "not_found", "challenge_id": args.challenge_id}))
            return 1

        files = conn.execute(
            """SELECT id, relative_path, sha256, file_size, detected_type
               FROM challenge_files
               WHERE challenge_id = ?
               ORDER BY id""",
            (args.challenge_id,),
        ).fetchall()

        events = conn.execute(
            """SELECT id, event, details, created_at
               FROM challenge_events
               WHERE challenge_id = ?
               ORDER BY id""",
            (args.challenge_id,),
        ).fetchall()

    print(
        json.dumps(
            {
                "challenge": dict(challenge),
                "files": [dict(f) for f in files],
                "events": [dict(e) for e in events],
            },
            indent=2,
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Safely register and inspect CTF challenges."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    reg = sub.add_parser("register", help="Register a local challenge file")
    reg.add_argument("file_path", help="Path to local challenge file or ZIP archive")
    reg.add_argument("--name", default=None, help="Optional display name")
    reg.add_argument(
        "--category",
        default=None,
        choices=sorted(ALLOWED_CATEGORIES),
        help="Optional challenge category",
    )
    reg.set_defaults(func=_cmd_register)

    ls = sub.add_parser("list", help="List registered challenges")
    ls.set_defaults(func=_cmd_list)

    info = sub.add_parser("info", help="Show challenge metadata, files, and events")
    info.add_argument("challenge_id", type=int, help="Numeric challenge ID")
    info.set_defaults(func=_cmd_info)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
