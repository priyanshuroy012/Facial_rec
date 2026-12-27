from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from photo_vault.exceptions import ErasureIncompleteError
from photo_vault.models import ErasureReceipt
from photo_vault.security import write_json_overwrite

from .providers import AuditSecretProvider

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class ChainVerificationReport:
    is_valid: bool
    entries_verified: int
    head_hmac: str
    first_error_line: Optional[int]
    reason: str


class AuditLogger:
    """Append-only external JSONL audit log with HMAC-SHA256 hash chaining."""

    def __init__(
        self,
        log_path: Path,
        secret_provider: AuditSecretProvider,
    ) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._key_id, self._secret_key = secret_provider.get_key()

    @property
    def key_id(self) -> str:
        return self._key_id

    def _tail_state(self) -> tuple[int, str, Optional[str]]:
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            return 0, GENESIS_HASH, None
        raw_lines = self.log_path.read_bytes().splitlines()
        if not raw_lines:
            return 0, GENESIS_HASH, None
        last = json.loads(raw_lines[-1].decode("utf-8"))
        return int(last["seq_id"]), str(last["hmac"]), last.get("timestamp_utc")

    def _compute_hmac(self, prev_hmac: str, payload: dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        msg = prev_hmac.encode("ascii") + b":" + canonical
        return hmac.new(self._secret_key, msg, hashlib.sha256).hexdigest()

    def log_event(
        self,
        *,
        actor_id: str,
        role: str,
        session_id: str,
        action: str,
        target_uuid: str,
        outcome: str,
        metadata: Optional[dict[str, Any]] = None,
    ) -> str:
        if not actor_id.strip() or not role.strip() or not session_id.strip():
            raise ValueError("actor_id, role, and session_id must be non-empty.")

        with self._lock:
            last_seq, prev_hmac, prev_ts = self._tail_state()
            now_iso = datetime.now(timezone.utc).isoformat()
            if prev_ts is not None and now_iso < prev_ts:
                now_iso = prev_ts

            payload = {
                "seq_id": last_seq + 1,
                "timestamp_utc": now_iso,
                "actor_id": actor_id.strip(),
                "role": role.strip(),
                "session_id": session_id.strip(),
                "action": action,
                "target_uuid": target_uuid,
                "outcome": outcome,
                "hmac_key_id": self._key_id,
                "metadata": metadata or {},
            }
            entry_hmac = self._compute_hmac(prev_hmac, payload)
            record = {**payload, "prev_hmac": prev_hmac, "hmac": entry_hmac}

            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            return entry_hmac

    def record_erasure_receipt(
        self,
        receipt: ErasureReceipt,
        *,
        session_id: str,
        role: str = "Administrator",
    ) -> str:
        target = receipt.image_uuid or receipt.person_uuid
        return self.log_event(
            actor_id=receipt.actor_id,
            role=role,
            session_id=session_id,
            action="VAULT_ERASURE_PERSON" if receipt.image_uuid is None else "VAULT_ERASURE_IMAGE",
            target_uuid=target,
            outcome=receipt.status.upper(),
            metadata={
                "journal_id": receipt.journal_id,
                "case_uuid": receipt.case_uuid,
                "person_uuid": receipt.person_uuid,
                "image_uuid": receipt.image_uuid,
                "reason": receipt.reason,
                "attempt_count": receipt.attempt_count,
                "deleted_count": len(receipt.deleted_files),
                "sha256_before_erase": list(receipt.sha256_before_erase),
                "failed_files": list(receipt.failed_files),
                "unresolved_files": list(receipt.unresolved_files),
            },
        )

    def record_erasure_error(
        self,
        exc: ErasureIncompleteError,
        *,
        session_id: str,
        role: str = "Administrator",
    ) -> Optional[str]:
        if isinstance(exc.receipt, ErasureReceipt):
            return self.record_erasure_receipt(exc.receipt, session_id=session_id, role=role)
        return None

    def verify_chain(self) -> ChainVerificationReport:
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            return ChainVerificationReport(
                is_valid=True,
                entries_verified=0,
                head_hmac=GENESIS_HASH,
                first_error_line=None,
                reason="Empty audit log.",
            )

        expected_prev = GENESIS_HASH
        expected_seq = 1
        prev_ts: Optional[str] = None
        verified = 0

        with self.log_path.open("r", encoding="utf-8") as handle:
            for line_no, raw in enumerate(handle, start=1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return ChainVerificationReport(
                        False, verified, expected_prev, line_no, "Malformed JSON line."
                    )

                if entry.get("seq_id") != expected_seq:
                    return ChainVerificationReport(
                        False, verified, expected_prev, line_no, "Sequence number mismatch."
                    )
                if entry.get("prev_hmac") != expected_prev:
                    return ChainVerificationReport(
                        False, verified, expected_prev, line_no, "Broken prev_hmac chain link."
                    )
                if entry.get("hmac_key_id") != self._key_id:
                    return ChainVerificationReport(
                        False, verified, expected_prev, line_no, "HMAC key ID mismatch."
                    )

                ts = entry.get("timestamp_utc")
                if prev_ts is not None and isinstance(ts, str) and ts < prev_ts:
                    return ChainVerificationReport(
                        False, verified, expected_prev, line_no, "Timestamp regression detected."
                    )

                payload = {k: v for k, v in entry.items() if k not in ("prev_hmac", "hmac")}
                recomputed = self._compute_hmac(expected_prev, payload)
                if not hmac.compare_digest(recomputed, str(entry.get("hmac", ""))):
                    return ChainVerificationReport(
                        False, verified, expected_prev, line_no, "HMAC signature mismatch."
                    )

                expected_prev = recomputed
                expected_seq += 1
                verified += 1
                if isinstance(ts, str):
                    prev_ts = ts

        return ChainVerificationReport(
            is_valid=True,
            entries_verified=verified,
            head_hmac=expected_prev,
            first_error_line=None,
            reason=f"Verified {verified} entries.",
        )

    def write_verification_report(self, output_path: Path) -> ChainVerificationReport:
        report = self.verify_chain()
        write_json_overwrite(
            output_path,
            {
                "log_path": str(self.log_path),
                "hmac_key_id": self._key_id,
                "is_valid": report.is_valid,
                "entries_verified": report.entries_verified,
                "head_hmac": report.head_hmac,
                "first_error_line": report.first_error_line,
                "reason": report.reason,
            },
        )
        return report