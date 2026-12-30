"""Zero-dependency YAML frontmatter encoder/decoder and safe ID/slug helpers."""

import json
import re
import secrets
from .models import KnowledgeValidationError, RECORD_TYPE_DIRS

_SLUG_RE = re.compile(r"[^a-z0-9]+")
_FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n?(.*)$", re.DOTALL)


def generate_record_id(record_type: str) -> str:
    _, prefix = RECORD_TYPE_DIRS[record_type]
    return f"k-{prefix}-{secrets.token_hex(6)}"


def slugify_title(title: str, max_len: int = 48) -> str:
    slug = _SLUG_RE.sub("-", (title or "").lower()).strip("-")
    return (slug[:max_len].rstrip("-")) or "record"


def _format_scalar(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(str(value), ensure_ascii=False)


def _parse_scalar(raw: str):
    text = raw.strip()
    if text in {"", "null", "~"}:
        return None
    if text == "true":
        return True
    if text == "false":
        return False
    if text.startswith('"') and text.endswith('"'):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text[1:-1]
    if text.startswith("'") and text.endswith("'") and len(text) >= 2:
        return text[1:-1].replace("''", "'")
    if text == "[]":
        return []
    if re.match(r"^-?\d+$", text):
        return int(text)
    if re.match(r"^-?\d+\.\d+$", text):
        return float(text)
    return text


def render_markdown(frontmatter: dict, body: str) -> str:
    """Render deterministic YAML frontmatter + Markdown body."""
    lines = ["---"]
    for key, value in frontmatter.items():
        if isinstance(value, list):
            if not value:
                lines.append(f"{key}: []")
            else:
                lines.append(f"{key}:")
                for item in value:
                    lines.append(f"  - {_format_scalar(item)}")
        else:
            lines.append(f"{key}: {_format_scalar(value)}")
    lines.append("---")
    lines.append("")
    if body:
        lines.append(body.rstrip() + "\n")
    return "\n".join(lines)


def parse_markdown(text: str) -> tuple[dict, str]:
    """Parse YAML frontmatter and Markdown body from a vault note."""
    normalized = text.replace("\r\n", "\n")
    match = _FRONTMATTER_RE.match(normalized)
    if not match:
        return {}, normalized

    fm_block, body = match.group(1), match.group(2)
    if body.startswith("\n"):
        body = body[1:]

    data: dict = {}
    current_list_key: str | None = None
    for line in fm_block.split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("  - ") and current_list_key is not None:
            data[current_list_key].append(_parse_scalar(line[4:]))
            continue
        current_list_key = None
        if ":" not in line:
            raise KnowledgeValidationError(f"Malformed frontmatter line: {line!r}")
        key, raw_val = line.split(":", 1)
        key = key.strip()
        if not raw_val.strip():
            data[key] = []
            current_list_key = key
        else:
            data[key] = _parse_scalar(raw_val)

    return data, body
