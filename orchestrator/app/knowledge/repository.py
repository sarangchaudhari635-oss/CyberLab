"""Parameterized SQLite index repository for knowledge records and entity links."""

import json


def _decode_row(row) -> dict:
    data = dict(row)
    try:
        data["tags"] = json.loads(data.pop("tags_json", "[]"))
    except (TypeError, json.JSONDecodeError):
        data["tags"] = []
    try:
        data["metadata"] = json.loads(data.pop("metadata_json", "{}"))
    except (TypeError, json.JSONDecodeError):
        data["metadata"] = {}
    return data


class KnowledgeRepository:
    def insert_record(self, conn, record: dict, links: list[dict]) -> None:
        conn.execute(
            """INSERT INTO knowledge_records (
                   record_id, record_type, title, relative_path, status,
                   category, tags_json, metadata_json, version, sha256,
                   created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                record["record_id"],
                record["record_type"],
                record["title"],
                record["relative_path"],
                record.get("status"),
                record.get("category"),
                json.dumps(record.get("tags", [])),
                json.dumps(record.get("metadata", {})),
                record["version"],
                record["sha256"],
                record["created_at"],
                record["updated_at"],
            ),
        )
        self._replace_links(conn, record["record_id"], links, record["created_at"])

    def update_record(self, conn, record: dict, links: list[dict] | None) -> int:
        cursor = conn.execute(
            """UPDATE knowledge_records
               SET title = ?,
                   status = ?,
                   category = ?,
                   tags_json = ?,
                   metadata_json = ?,
                   version = ?,
                   sha256 = ?,
                   updated_at = ?
               WHERE record_id = ? AND version = ?""",
            (
                record["title"],
                record.get("status"),
                record.get("category"),
                json.dumps(record.get("tags", [])),
                json.dumps(record.get("metadata", {})),
                record["version"],
                record["sha256"],
                record["updated_at"],
                record["record_id"],
                record["version"] - 1,
            ),
        )
        if cursor.rowcount == 1 and links is not None:
            self._replace_links(conn, record["record_id"], links, record["updated_at"])
        return cursor.rowcount

    def _replace_links(self, conn, source_id: str, links: list[dict], timestamp: str) -> None:
        conn.execute("DELETE FROM knowledge_links WHERE source_record_id = ?", (source_id,))
        for link in links:
            conn.execute(
                """INSERT OR IGNORE INTO knowledge_links (
                       source_record_id, target_type, target_id, relation, created_at
                   ) VALUES (?, ?, ?, ?, ?)""",
                (source_id, link["target_type"], link["target_id"], link["relation"], timestamp),
            )

    def get_record(self, conn, record_id: str) -> dict | None:
        row = conn.execute(
            "SELECT * FROM knowledge_records WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        if row is None:
            return None
        data = _decode_row(row)
        data["links"] = self.get_links(conn, record_id)
        return data

    def get_links(self, conn, record_id: str) -> list[dict]:
        rows = conn.execute(
            """SELECT target_type, target_id, relation, created_at
               FROM knowledge_links
               WHERE source_record_id = ?
               ORDER BY id""",
            (record_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def list_records(
        self,
        conn,
        *,
        record_type: str | None = None,
        category: str | None = None,
        status: str | None = None,
        tag: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list = []
        if record_type:
            clauses.append("record_type = ?")
            params.append(record_type.strip().lower())
        if category:
            clauses.append("category = ?")
            params.append(category.strip().lower())
        if status:
            clauses.append("status = ?")
            params.append(status.strip().lower())
        if tag:
            clauses.append("tags_json LIKE ?")
            params.append(f'%"{tag.strip().lower()}"%')

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM knowledge_records {where_sql} "
            "ORDER BY updated_at DESC, record_id DESC LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        rows = conn.execute(sql, tuple(params)).fetchall()
        results = [_decode_row(r) for r in rows]
        for item in results:
            item["links"] = self.get_links(conn, item["record_id"])
        return results

    def search_records(
        self,
        conn,
        *,
        query: str | None = None,
        record_type: str | None = None,
        category: str | None = None,
        status: str | None = None,
        tag: str | None = None,
        entity_type: str | None = None,
        entity_id: str | None = None,
        limit: int = 50,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list = []
        if record_type:
            clauses.append("kr.record_type = ?")
            params.append(record_type.strip().lower())
        if category:
            clauses.append("kr.category = ?")
            params.append(category.strip().lower())
        if status:
            clauses.append("kr.status = ?")
            params.append(status.strip().lower())
        if tag:
            clauses.append("kr.tags_json LIKE ?")
            params.append(f'%"{tag.strip().lower()}"%')
        if query and query.strip():
            like = f"%{query.strip()}%"
            clauses.append("(kr.title LIKE ? OR kr.tags_json LIKE ? OR kr.metadata_json LIKE ?)")
            params.extend([like, like, like])
        if entity_type and entity_id:
            clauses.append(
                """EXISTS (
                       SELECT 1 FROM knowledge_links kl
                       WHERE kl.source_record_id = kr.record_id
                         AND kl.target_type = ?
                         AND kl.target_id = ?
                   )"""
            )
            params.extend([entity_type.strip().lower(), entity_id.strip()])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT kr.* FROM knowledge_records kr {where_sql} "
            "ORDER BY kr.updated_at DESC, kr.record_id DESC LIMIT ?"
        )
        params.append(limit)
        rows = conn.execute(sql, tuple(params)).fetchall()
        results = [_decode_row(r) for r in rows]
        for item in results:
            item["links"] = self.get_links(conn, item["record_id"])
        return results

    def find_related(self, conn, record_id: str, limit: int = 50) -> list[dict]:
        related_ids: dict[str, set[str]] = {}
        for r in conn.execute(
            """SELECT target_id, relation FROM knowledge_links
               WHERE source_record_id = ? AND target_type = 'knowledge_record'""",
            (record_id,),
        ):
            related_ids.setdefault(r["target_id"], set()).add(f"outgoing:{r['relation']}")
        for r in conn.execute(
            """SELECT source_record_id, relation FROM knowledge_links
               WHERE target_type = 'knowledge_record' AND target_id = ?""",
            (record_id,),
        ):
            related_ids.setdefault(r["source_record_id"], set()).add(f"incoming:{r['relation']}")
        for r in conn.execute(
            """SELECT DISTINCT kl2.source_record_id, kl1.target_type, kl1.target_id
               FROM knowledge_links kl1
               JOIN knowledge_links kl2
                 ON kl1.target_type = kl2.target_type
                AND kl1.target_id = kl2.target_id
               WHERE kl1.source_record_id = ?
                 AND kl1.target_type != 'knowledge_record'
                 AND kl2.source_record_id != ?""",
            (record_id, record_id),
        ):
            related_ids.setdefault(r["source_record_id"], set()).add(
                f"shared:{r['target_type']}:{r['target_id']}"
            )
        related_ids.pop(record_id, None)
        results: list[dict] = []
        for other_id, reasons in list(related_ids.items())[:limit]:
            rec = self.get_record(conn, other_id)
            if rec is not None:
                rec["relation_reasons"] = sorted(reasons)
                results.append(rec)
        return results
