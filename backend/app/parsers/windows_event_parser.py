import csv
import io
import json
from typing import Any, Dict, List

from app.services.normalization.normalizer import ParseResult, normalize_event_record

WINDOWS_EVENT_ID_MAP = {
    "4624": ("authentication", "windows_logon_success", "success", "info"),
    "4625": ("authentication", "windows_logon_failed", "failure", "medium"),
    "4688": ("process", "process_created", "success", "info"),
    "4672": ("authentication", "special_privileges_assigned", "success", "low"),
    "5156": ("network", "outbound_connection", "success", "info"),
}


def _map_windows_record(record: Dict[str, Any]) -> Dict[str, Any]:
    event_code = str(record.get("EventID") or record.get("event_id_code") or record.get("Id") or "").strip()
    cat, action, outcome, sev = WINDOWS_EVENT_ID_MAP.get(
        event_code,
        (
            str(record.get("event_category") or record.get("Category") or "system").lower(),
            str(record.get("event_action") or record.get("TaskDisplayName") or f"windows_event_{event_code or 'unknown'}").lower(),
            str(record.get("event_outcome") or "unknown").lower(),
            str(record.get("LevelDisplayName") or record.get("severity") or "info").lower(),
        ),
    )
    return {
        "event_timestamp": record.get("TimeCreated") or record.get("event_timestamp") or record.get("timestamp"),
        "hostname": record.get("Computer") or record.get("MachineName") or record.get("hostname"),
        "username": record.get("TargetUserName") or record.get("SubjectUserName") or record.get("username"),
        "source_ip": record.get("IpAddress") or record.get("SourceAddress") or record.get("source_ip"),
        "destination_ip": record.get("DestAddress") or record.get("destination_ip"),
        "source_port": record.get("IpPort") or record.get("SourcePort") or record.get("source_port"),
        "destination_port": record.get("DestPort") or record.get("destination_port"),
        "process_name": record.get("NewProcessName") or record.get("ProcessName") or record.get("process_name"),
        "process_command": record.get("CommandLine") or record.get("process_command"),
        "event_category": cat,
        "event_action": action,
        "event_outcome": outcome,
        "severity": record.get("severity") or sev,
        "windows_event_id": event_code or None,
    }


def parse_windows_events(
    content: str,
    *,
    dataset_name: str,
    provenance: str,
    source_type: str = "windows_event",
) -> ParseResult:
    result = ParseResult()
    text = content.strip()
    if not text:
        result.total_records = 1
        result.errors.append({"line": 1, "error": "Empty Windows event export", "raw_snippet": ""})
        return result

    rows: List[tuple[int, Dict[str, Any]]] = []
    if text.startswith("{") or text.startswith("["):
        try:
            loaded = json.loads(text)
            items = loaded if isinstance(loaded, list) else loaded.get("events", [loaded])
            for idx, item in enumerate(items, start=1):
                if isinstance(item, dict):
                    rows.append((idx, item))
                else:
                    result.total_records += 1
                    result.errors.append({"line": idx, "error": "Windows JSON item is not an object", "raw_snippet": str(item)[:200]})
        except json.JSONDecodeError as exc:
            result.total_records = 1
            result.errors.append({"line": 1, "error": f"Invalid Windows JSON export: {exc.msg}", "raw_snippet": text[:200]})
            return result
    else:
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            result.total_records = 1
            result.errors.append({"line": 1, "error": "Missing CSV header in Windows event export", "raw_snippet": text[:200]})
            return result
        for line_no, row in enumerate(reader, start=2):
            if None in row:
                result.total_records += 1
                result.errors.append({"line": line_no, "error": "Malformed CSV row in Windows export", "raw_snippet": str(row)[:200]})
                continue
            rows.append((line_no, {k.strip(): v for k, v in row.items() if k}))

    result.total_records += len(rows)
    for line_no, raw_row in rows:
        try:
            mapped = _map_windows_record(raw_row)
            normalized = normalize_event_record(
                mapped,
                source_type=source_type,
                dataset_name=dataset_name,
                provenance=provenance,
                raw_event=raw_row,
            )
            result.records.append(normalized)
        except Exception as exc:
            result.errors.append(
                {
                    "line": line_no,
                    "error": f"Windows event normalization failed: {exc}",
                    "raw_snippet": json.dumps(raw_row, default=str)[:200],
                }
            )
    return result
