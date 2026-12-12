import csv
import io
from typing import Dict

from app.services.normalization.normalizer import ParseResult, normalize_event_record


def parse_csv_events(
    content: str,
    *,
    dataset_name: str,
    provenance: str,
    source_type: str = "csv",
) -> ParseResult:
    result = ParseResult()
    text = content.strip()
    if not text:
        result.total_records = 1
        result.errors.append({"line": 1, "error": "Empty CSV file", "raw_snippet": ""})
        return result

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        result.total_records = 1
        result.errors.append({"line": 1, "error": "Missing CSV header row", "raw_snippet": text[:200]})
        return result

    for line_no, row in enumerate(reader, start=2):
        result.total_records += 1
        if None in row:
            result.errors.append(
                {
                    "line": line_no,
                    "error": "Malformed CSV row with extra unmapped columns",
                    "raw_snippet": str(row)[:200],
                }
            )
            continue
        cleaned: Dict[str, str] = {k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}
        try:
            normalized = normalize_event_record(
                cleaned,
                source_type=source_type,
                dataset_name=dataset_name,
                provenance=provenance,
                raw_event=cleaned,
            )
            result.records.append(normalized)
        except Exception as exc:
            result.errors.append(
                {
                    "line": line_no,
                    "error": f"CSV normalization failed: {exc}",
                    "raw_snippet": str(cleaned)[:200],
                }
            )
    return result
