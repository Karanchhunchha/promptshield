"""Append-only JSONL audit log.

Raw text is never written -- only its SHA-256 -- and PII/secret evidence is
masked, so the log itself does not become a secret store.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .models import Decision


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, decision: Decision) -> dict:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            **decision.to_dict(mask_evidence=True),
        }
        record.pop("redacted_text", None)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record
