"""Local host-side CLI for lab infrastructure, targets, scope, and research tracking.

Performs no network scanning, Docker actions, or vulnerability testing.
"""

import argparse
import json
import secrets
import sys

try:
    from .app.database import format_utc, get_connection, initialize_database, utc_now
    from .scope_engine import (
        ALLOWED_ENVIRONMENT_TYPES,
        ALLOWED_PROTOCOLS,
        ALLOWED_TARGET_TYPES,
        validate_internal_network,
        validate_scope_request,
        validate_target_host,
    )
except ImportError:
    from app.database import format_utc, get_connection, initialize_database, utc_now
    from scope_engine import (
        ALLOWED_ENVIRONMENT_TYPES,
        ALLOWED_PROTOCOLS,
        ALLOWED_TARGET_TYPES,
        validate_internal_network,
        validate_scope_request,
        validate_target_host,
    )


def _format_scope_row(row) -> dict:
    data = dict(row)
    data["approval_required"] = bool(data["approval_required"])
    for key in ("permitted_actions", "prohibited_actions", "allowed_networks"):
        raw = data.get(key)
        try:
            data[key] = json.loads(raw) if raw else []
        except (TypeError, json.JSONDecodeError):
            data[key] = []
    return data


def _cmd_lab_create(args) -> int:
    name = args.name.strip()
    if not name:
        print(json.dumps({"error": "invalid_name"}))
        return 1
    network_id = None
    if args.network:
        try:
            network_id = validate_internal_network(args.network)
        except ValueError as exc:
            print(json.dumps({"error": "invalid_network", "message": str(exc)}))
            return 1

    initialize_database()
    now_str = format_utc(utc_now())
    lab_uid = f"lab-{secrets.token_hex(6)}"
    with get_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO labs (
                   lab_uid, name, description, environment_type,
                   network_identifier, status, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?)""",
            (lab_uid, name, args.description, args.environment_type, network_id, now_str, now_str),
        )
        lab_id = cursor.lastrowid
        conn.commit()
        row = conn.execute("SELECT * FROM labs WHERE id = ?", (lab_id,)).fetchone()
    print(json.dumps(dict(row), indent=2))
    return 0


def _cmd_lab_list(_args) -> int:
    initialize_database()
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM labs ORDER BY id DESC").fetchall()
    print(json.dumps([dict(r) for r in rows], indent=2))
    return 0


def _cmd_lab_info(args) -> int:
    initialize_database()
    with get_connection() as conn:
        lab = conn.execute("SELECT * FROM labs WHERE id = ?", (args.lab_id,)).fetchone()
        if lab is None:
            print(json.dumps({"error": "lab_not_found", "lab_id": args.lab_id}))
            return 1
        targets = conn.execute(
            "SELECT * FROM lab_targets WHERE lab_id = ? ORDER BY id DESC", (args.lab_id,)
        ).fetchall()
        scopes = conn.execute(
            "SELECT * FROM lab_scope WHERE lab_id = ? ORDER BY id DESC", (args.lab_id,)
        ).fetchall()
    print(
        json.dumps(
            {
                "lab": dict(lab),
                "targets": [dict(t) for t in targets],
                "scopes": [_format_scope_row(s) for s in scopes],
            },
            indent=2,
        )
    )
    return 0


def _cmd_target_register(args) -> int:
    try:
        host = validate_target_host(args.host)
    except ValueError as exc:
        print(json.dumps({"error": "invalid_host", "message": str(exc)}))
        return 1

    initialize_database()
    now_str = format_utc(utc_now())
    target_uid = f"tgt-{secrets.token_hex(6)}"
    with get_connection() as conn:
        lab = conn.execute("SELECT id FROM labs WHERE id = ?", (args.lab_id,)).fetchone()
        if lab is None:
            print(json.dumps({"error": "lab_not_found", "lab_id": args.lab_id}))
            return 1
        cursor = conn.execute(
            """INSERT INTO lab_targets (
                   lab_id, target_uid, name, software_name, software_version,
                   target_type, host_identifier, port, protocol, environment,
                   authorization_notes, version_source, status, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'manual', 'active', ?, ?)""",
            (
                args.lab_id,
                target_uid,
                args.name.strip(),
                args.software,
                args.software_version,
                args.target_type,
                host,
                args.port,
                args.protocol,
                args.environment,
                args.auth_notes,
                now_str,
                now_str,
            ),
        )
        tid = cursor.lastrowid
        conn.commit()
        row = conn.execute("SELECT * FROM lab_targets WHERE id = ?", (tid,)).fetchone()
    print(json.dumps(dict(row), indent=2))
    return 0


def _cmd_target_list(args) -> int:
    initialize_database()
    with get_connection() as conn:
        if args.lab_id is not None:
            rows = conn.execute(
                "SELECT * FROM lab_targets WHERE lab_id = ? ORDER BY id DESC",
                (args.lab_id,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM lab_targets ORDER BY id DESC").fetchall()
    print(json.dumps([dict(r) for r in rows], indent=2))
    return 0


def _cmd_target_info(args) -> int:
    initialize_database()
    with get_connection() as conn:
        target = conn.execute(
            "SELECT * FROM lab_targets WHERE id = ?", (args.target_id,)
        ).fetchone()
        if target is None:
            print(json.dumps({"error": "target_not_found", "target_id": args.target_id}))
            return 1
        scopes = conn.execute(
            "SELECT * FROM lab_scope WHERE lab_id = ? AND (target_id = ? OR target_id IS NULL) ORDER BY id DESC",
            (target["lab_id"], args.target_id),
        ).fetchall()
        hyps = conn.execute(
            "SELECT * FROM research_hypotheses WHERE target_id = ? ORDER BY id DESC",
            (args.target_id,),
        ).fetchall()
    print(
        json.dumps(
            {
                "target": dict(target),
                "scopes": [_format_scope_row(s) for s in scopes],
                "hypotheses": [dict(h) for h in hyps],
            },
            indent=2,
        )
    )
    return 0


def _cmd_scope_list(args) -> int:
    initialize_database()
    with get_connection() as conn:
        if args.lab_id is not None:
            rows = conn.execute(
                "SELECT * FROM lab_scope WHERE lab_id = ? ORDER BY id DESC",
                (args.lab_id,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM lab_scope ORDER BY id DESC").fetchall()
    print(json.dumps([_format_scope_row(r) for r in rows], indent=2))
    return 0


def _cmd_scope_validate(args) -> int:
    initialize_database()
    with get_connection() as conn:
        decision = validate_scope_request(
            conn,
            scope_id=args.scope_id,
            target_id=args.target_id,
            operation=args.operation,
            request_count=args.requests,
            approval_id=args.approval_id,
        )
    print(json.dumps(decision, indent=2))
    return 0 if decision["allowed"] else 1


def _cmd_research_hypotheses(args) -> int:
    initialize_database()
    with get_connection() as conn:
        target = conn.execute(
            "SELECT id FROM lab_targets WHERE id = ?", (args.target_id,)
        ).fetchone()
        if target is None:
            print(json.dumps({"error": "target_not_found", "target_id": args.target_id}))
            return 1
        rows = conn.execute(
            "SELECT * FROM research_hypotheses WHERE target_id = ? ORDER BY id DESC",
            (args.target_id,),
        ).fetchall()
    print(json.dumps([dict(r) for r in rows], indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Manage authorized research labs, targets, scopes, and hypotheses."
    )
    top = parser.add_subparsers(dest="group", required=True)

    # lab
    lab_p = top.add_parser("lab", help="Manage lab environments")
    lab_sub = lab_p.add_subparsers(dest="action", required=True)
    lc = lab_sub.add_parser("create", help="Create a lab environment")
    lc.add_argument("--name", required=True)
    lc.add_argument("--environment-type", required=True, choices=sorted(ALLOWED_ENVIRONMENT_TYPES))
    lc.add_argument("--description", default=None)
    lc.add_argument("--network", default=None)
    lc.set_defaults(func=_cmd_lab_create)
    ll = lab_sub.add_parser("list", help="List lab environments")
    ll.set_defaults(func=_cmd_lab_list)
    li = lab_sub.add_parser("info", help="Show lab details")
    li.add_argument("lab_id", type=int)
    li.set_defaults(func=_cmd_lab_info)

    # target
    tgt_p = top.add_parser("target", help="Manage lab targets")
    tgt_sub = tgt_p.add_subparsers(dest="action", required=True)
    tr = tgt_sub.add_parser("register", help="Register a target in a lab")
    tr.add_argument("--lab-id", type=int, required=True)
    tr.add_argument("--name", required=True)
    tr.add_argument("--host", required=True)
    tr.add_argument("--environment", required=True)
    tr.add_argument("--target-type", default="web_app", choices=sorted(ALLOWED_TARGET_TYPES))
    tr.add_argument("--software", default=None)
    tr.add_argument("--software-version", default=None)
    tr.add_argument("--port", type=int, default=None)
    tr.add_argument("--protocol", default="https", choices=sorted(ALLOWED_PROTOCOLS))
    tr.add_argument("--auth-notes", default=None)
    tr.set_defaults(func=_cmd_target_register)
    tl = tgt_sub.add_parser("list", help="List targets")
    tl.add_argument("--lab-id", type=int, default=None)
    tl.set_defaults(func=_cmd_target_list)
    ti = tgt_sub.add_parser("info", help="Show target details")
    ti.add_argument("target_id", type=int)
    ti.set_defaults(func=_cmd_target_info)

    # scope
    sc_p = top.add_parser("scope", help="Inspect and validate authorization scopes")
    sc_sub = sc_p.add_subparsers(dest="action", required=True)
    sl = sc_sub.add_parser("list", help="List authorization scopes")
    sl.add_argument("--lab-id", type=int, default=None)
    sl.set_defaults(func=_cmd_scope_list)
    sv = sc_sub.add_parser("validate", help="Validate an operation against scope")
    sv.add_argument("scope_id", type=int)
    sv.add_argument("--target-id", type=int, required=True)
    sv.add_argument("--operation", required=True)
    sv.add_argument("--requests", type=int, default=1)
    sv.add_argument("--approval-id", type=int, default=None)
    sv.set_defaults(func=_cmd_scope_validate)

    # research
    rs_p = top.add_parser("research", help="Inspect research hypotheses")
    rs_sub = rs_p.add_subparsers(dest="action", required=True)
    rh = rs_sub.add_parser("hypotheses", help="List hypotheses for a target")
    rh.add_argument("target_id", type=int)
    rh.set_defaults(func=_cmd_research_hypotheses)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
