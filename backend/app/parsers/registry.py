from typing import Callable, Dict

from app.parsers.csv_parser import parse_csv_events
from app.parsers.json_parser import parse_json_events
from app.parsers.linux_auth_parser import parse_linux_auth_logs
from app.parsers.linux_syslog_parser import parse_linux_syslog
from app.parsers.windows_event_parser import parse_windows_events
from app.services.normalization.normalizer import ParseResult

SUPPORTED_SOURCE_TYPES = {
    "json": "JSON / NDJSON Security Events",
    "csv": "CSV Security Dataset",
    "linux_auth": "Linux Authentication Log (auth.log / secure)",
    "linux_syslog": "Linux System Log (syslog)",
    "windows_event": "Windows Security Event Export (JSON/CSV)",
    "synthetic_lab": "Controlled Synthetic Laboratory Scenario",
}

PARSER_MAP: Dict[str, Callable[..., ParseResult]] = {
    "json": parse_json_events,
    "csv": parse_csv_events,
    "linux_auth": parse_linux_auth_logs,
    "linux_syslog": parse_linux_syslog,
    "windows_event": parse_windows_events,
    "synthetic_lab": parse_json_events,
}


def parse_by_source_type(
    source_type: str,
    content: str,
    *,
    dataset_name: str,
    provenance: str,
) -> ParseResult:
    parser = PARSER_MAP.get(source_type)
    if parser is None:
        raise ValueError(
            f"Unsupported source_type '{source_type}'. Supported types: {', '.join(SUPPORTED_SOURCE_TYPES.keys())}"
        )
    return parser(
        content,
        dataset_name=dataset_name,
        provenance=provenance,
        source_type=source_type,
    )
