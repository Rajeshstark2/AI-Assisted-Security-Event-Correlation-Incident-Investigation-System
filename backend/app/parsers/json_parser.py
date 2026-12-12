import json
from typing import Any, Dict

from app.services.normalization.normalizer import ParseResult, normalize_event_record


def parse_json_events(
    content: str,
    *,
    dataset_name: str,
    provenance: str,
    source_type: str = "json",
) -> ParseResult:
    result = ParseResult()
    text = content.strip()
    if not text:
        result.total_records = 1
        result.errors.append({"line": 1, "error": "Empty JSON payload", "raw_snippet": ""})
        return result

    items: list[tuple[int, Any]] = []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            items = [(idx + 1, item) for idx, item in enumerate(parsed)]
        elif isinstance(parsed, dict):
            if "events" in parsed and isinstance(parsed["events"], list):
                items = [(idx + 1, item) for idx, item in enumerate(parsed["events"])]
            elif "records" in parsed and isinstance(parsed["records"], list):
                items = [(idx + 1, item) for idx, item in enumerate(parsed["records"])]
            else:
                items = [(1, parsed)]
        else:
            result.total_records = 1
            result.errors.append({"line": 1, "error": "JSON root must be an object or array", "raw_snippet": text[:200]})
            return result
    except json.JSONDecodeError:
        # Fallback to NDJSON / JSON-lines
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                items.append((line_no, json.loads(stripped)))
            except json.JSONDecodeError as exc:
                result.total_records += 1
                result.errors.append({"line": line_no, "error": f"Invalid JSON line: {exc.msg}", "raw_snippet": stripped[:200]})

    result.total_records += len(items)
    for line_no, item in items:
        if not isinstance(item, dict):
            result.errors.append({"line": line_no, "error": "Record is not a JSON object", "raw_snippet": str(item)[:200]})
            continue
        try:
            normalized = normalize_event_record(
                item,
                source_type=source_type,
                dataset_name=dataset_name,
                provenance=provenance,
                raw_event=item,
            )
            result.records.append(normalized)
        except Exception as exc:
            result.errors.append(
                {
                    "line": line_no,
                    "error": f"Normalization failed: {exc}",
                    "raw_snippet": json.dumps(item, default=str)[:200],
                }
            )
    return result
