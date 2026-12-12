import re
from typing import Dict

from app.services.normalization.normalizer import ParseResult, normalize_event_record

SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<timestamp>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}T\S+))\s+"
    r"(?P<hostname>\S+)\s+(?P<process>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.+)$"
)
FAILED_SSH_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
ACCEPTED_SSH_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
SUDO_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*.*?(?:USER=(?P<target_user>\S+)\s*;\s*)?COMMAND=(?P<command>.+)$",
    re.IGNORECASE,
)


def parse_linux_auth_logs(
    content: str,
    *,
    dataset_name: str,
    provenance: str,
    source_type: str = "linux_auth",
) -> ParseResult:
    result = ParseResult()
    lines = [line for line in content.splitlines() if line.strip()]
    if not lines:
        result.total_records = 1
        result.errors.append({"line": 1, "error": "Empty Linux auth log payload", "raw_snippet": ""})
        return result

    for line_no, line in enumerate(lines, start=1):
        result.total_records += 1
        match = SYSLOG_PREFIX_RE.match(line.strip())
        if not match:
            result.errors.append(
                {
                    "line": line_no,
                    "error": "Unrecognized syslog/auth.log line format",
                    "raw_snippet": line.strip()[:200],
                }
            )
            continue

        ts = match.group("timestamp")
        hostname = match.group("hostname")
        process = match.group("process")
        message = match.group("message")

        fields: Dict[str, object] = {
            "event_timestamp": ts,
            "hostname": hostname,
            "process_name": process,
            "event_category": "authentication",
            "event_action": "auth_event",
            "event_outcome": "unknown",
            "severity": "info",
            "message": message,
        }

        if m_fail := FAILED_SSH_RE.search(message):
            fields.update(
                {
                    "username": m_fail.group("user"),
                    "source_ip": m_fail.group("ip"),
                    "source_port": m_fail.group("port"),
                    "event_action": "ssh_login_failed",
                    "event_outcome": "failure",
                    "severity": "medium",
                }
            )
        elif m_ok := ACCEPTED_SSH_RE.search(message):
            fields.update(
                {
                    "username": m_ok.group("user"),
                    "source_ip": m_ok.group("ip"),
                    "source_port": m_ok.group("port"),
                    "event_action": "ssh_login_succeeded",
                    "event_outcome": "success",
                    "severity": "info",
                }
            )
        elif m_sudo := SUDO_RE.search(message):
            fields.update(
                {
                    "username": m_sudo.group("user"),
                    "process_command": m_sudo.group("command").strip(),
                    "event_category": "command",
                    "event_action": "sudo_command",
                    "event_outcome": "success",
                    "severity": "low",
                }
            )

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
                    "error": f"Auth log normalization failed: {exc}",
                    "raw_snippet": line.strip()[:200],
                }
            )
    return result
