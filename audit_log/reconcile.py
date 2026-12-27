from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ReconciliationReport:
    journals_checked: int
    missing_in_audit: list[str]
    status_mismatches: list[str]
    orphaned_vault_entries: list[str]

    @property
    def is_clean(self) -> bool:
        return not (self.missing_in_audit or self.status_mismatches or self.orphaned_vault_entries)


def reconcile_erasure_journals(
    erasure_journal_dir: Path,
    audit_log_path: Path,
    vault_root: Path,
) -> ReconciliationReport:
    journal_entries: dict[str, dict] = {}
    if erasure_journal_dir.is_dir():
        for jf in sorted(erasure_journal_dir.glob("*.json")):
            data = json.loads(jf.read_text(encoding="utf-8"))
            jid = str(data.get("journal_id", jf.stem))
            journal_entries[jid] = data

    audit_tombstones: dict[str, str] = {}
    if audit_log_path.exists():
        for raw in audit_log_path.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            ev = json.loads(raw)
            action = ev.get("action", "")
            if action.startswith("VAULT_ERASURE_"):
                jid = str(ev.get("metadata", {}).get("journal_id", ""))
                if jid:
                    audit_tombstones[jid] = str(ev.get("outcome", "")).lower()

    missing_in_audit: list[str] = []
    status_mismatches: list[str] = []
    for jid, data in sorted(journal_entries.items()):
        j_status = str(data.get("status", "")).lower()
        if jid not in audit_tombstones:
            missing_in_audit.append(jid)
        elif audit_tombstones[jid] != j_status:
            status_mismatches.append(
                f"{jid}: journal={j_status} audit={audit_tombstones[jid]}"
            )

    orphaned_vault_entries: list[str] = []
    for folder in ("originals", "working", "derivatives", "research_derivatives"):
        base = vault_root / folder
        if not base.is_dir():
            continue
        for p in sorted(base.rglob(".tmp_*")):
            orphaned_vault_entries.append(p.relative_to(vault_root).as_posix())

    return ReconciliationReport(
        journals_checked=len(journal_entries),
        missing_in_audit=missing_in_audit,
        status_mismatches=status_mismatches,
        orphaned_vault_entries=orphaned_vault_entries,
    )