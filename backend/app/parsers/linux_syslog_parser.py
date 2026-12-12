import re
from typing import Dict

from app.parsers.linux_auth_parser import SYSLOG_PREFIX_RE
from app.services.normalization.normalizer import ParseResult, normalize_event_record

OUTBOUND_RE = re.compile(
    r"(?:DST|dst|dest|to)=(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3}).*?(?:DPT|dpt|port)=(?P<dst_port>\d+)",
    re.IGNORECASE,
)
SRC_RE = re.compile(r"(?:SRC|src|from)=(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)
EXEC_RE = re.compile(r"(?:CMD|cmd|EXEC|exec|command)=(?P<cmd>.+)$", re.IGNORECASE)


def parse_linux_syslog(
    content: str,
    *,
    dataset_name: str,
    provenance: str,
    source_type: str = "linux_syslog",
) -> ParseResult:
    result = ParseResult()
    lines = [line for line in content.splitlines() if line.strip()]
    if not lines:
        result.total_records = 1
        result.errors.append({"line": 1, "error": "Empty Linux syslog payload", "raw_snippet": ""})
        return result

    for line_no, line in enumerate(lines, start=1):
        result.total_records += 1
        match = SYSLOG_PREFIX_RE.match(line.strip())
        if not match:
            result.errors.append(
                {
                    "line": line_no,
                    "error": "Unrecognized syslog line format",
                    "raw_snippet": line.strip()[:200],
                }
            )
            continue

        message = match.group("message")
        fields: Dict[str, object] = {
            "event_timestamp": match.group("timestamp"),
            "hostname": match.group("hostname"),
            "process_name": match.group("process"),
            "event_category": "system",
            "event_action": "syslog_message",
            "event_outcome": "success",
            "severity": "info",
            "message": message,
        }

        lower_msg = message.lower()
        if m_out := OUTBOUND_RE.search(message):
            fields["event_category"] = "network"
            fields["event_action"] = "outbound_connection"
            fields["destination_ip"] = m_out.group("dst_ip")
            fields["destination_port"] = m_out.group("dst_port")
            if m_src := SRC_RE.search(message):
                fields["source_ip"] = m_src.group("src_ip")
        elif m_exec := EXEC_RE.search(message):
            fields["event_category"] = "process"
            fields["event_action"] = "process_exec"
            fields["process_command"] = m_exec.group("cmd").strip()
        elif "error" in lower_msg or "denied" in lower_msg or "failed" in lower_msg:
            fields["event_outcome"] = "failure"
            fields["severity"] = "medium"

        try:
            normalized = normalize_event_record(
                fields,
                source_type=source_type,
                dataset_name=dataset_name,
                provenance=provenance,
                raw_event={"raw_line": line.strip(), "line_number": line_no},
            )
            result.records.append(normalized)
        except Exception as exc:
            result.errors.append(
                {
                    "line": line_no,
                    "error": f"Syslog normalization failed: {exc}",
                    "raw_snippet": line.strip()[:200],
                }
            )
    return result
