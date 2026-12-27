import hashlib
import hmac
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

try:
    import keyring
except ImportError:
    keyring = None

GENESIS_HASH = "0" * 64
KEYRING_SERVICE = "forensic_face_system"
KEYRING_USERNAME = "audit_hmac_secret"


class AuditLogger:
    """External append-only JSONL audit logger with HMAC-SHA256 hash chaining."""

    def __init__(
        self,
        log_path: str = "data/audit/events.hmac.log",
        secret_key: Optional[bytes] = None,
    ) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._secret_key = secret_key or self._load_or_create_secret()

    def _load_or_create_secret(self) -> bytes:
        # 1. Check OS Keyring first (recommended)
        if keyring is not None:
            stored = keyring.get_password(KEYRING_SERVICE, KEYRING_USERNAME)
            if stored:
                return bytes.fromhex(stored)

        # 2. Check dev environment variable fallback
        env_key = os.getenv("AUDIT_HMAC_SECRET_HEX")
        if env_key:
            return bytes.fromhex(env_key)

        # 3. Generate and persist a new 256-bit key in OS Keyring if available
        new_key = os.urandom(32)
        if keyring is not None:
            keyring.set_password(KEYRING_SERVICE, KEYRING_USERNAME, new_key.hex())
        return new_key

    def _get_last_hmac(self) -> Tuple[int, str]:
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            return 0, GENESIS_HASH

        with self.log_path.open("rb") as f:
            lines = f.read().splitlines()
            if not lines:
                return 0, GENESIS_HASH
            last_entry = json.loads(lines[-1].decode("utf-8"))
            return int(last_entry["seq_id"]), str(last_entry["hmac"])

    def _compute_hmac(self, prev_hmac: str, payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        message = f"{prev_hmac}:{canonical}".encode("utf-8")
        return hmac.new(self._secret_key, message, hashlib.sha256).hexdigest()

    def log_event(
        self,
        actor_id: str,
        role: str,
        action: str,
        target_uuid: str,
        outcome: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Appends an HMAC-chained event and returns its computed HMAC hex digest."""
        with self._lock:
            last_seq, prev_hmac = self._get_last_hmac()
            payload = {
                "seq_id": last_seq + 1,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor_id": actor_id,
                "role": role,
                "action": action,
                "target_uuid": target_uuid,
                "outcome": outcome,
                "metadata": metadata or {},
            }
            entry_hmac = self._compute_hmac(prev_hmac, payload)
            record = {**payload, "prev_hmac": prev_hmac, "hmac": entry_hmac}

            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())

            return entry_hmac

    def verify_chain(self) -> Tuple[bool, Optional[int], str]:
        """Verifies the entire audit chain. Returns (is_valid, broken_line_no, message)."""
        if not self.log_path.exists():
            return True, None, "Audit log does not exist yet (empty chain)."

        expected_prev = GENESIS_HASH
        expected_seq = 1

        with self.log_path.open("r", encoding="utf-8") as f:
            for line_no, raw_line in enumerate(f, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return False, line_no, f"Corrupted JSON on line {line_no}"

                if entry.get("seq_id") != expected_seq:
                    return False, line_no, f"Sequence mismatch on line {line_no}"
                if entry.get("prev_hmac") != expected_prev:
                    return False, line_no, f"Broken prev_hmac link on line {line_no}"

                payload = {
                    k: v for k, v in entry.items() if k not in ("prev_hmac", "hmac")
                }
                recomputed = self._compute_hmac(expected_prev, payload)
                if not hmac.compare_digest(recomputed, entry.get("hmac", "")):
                    return False, line_no, f"HMAC tamper detected on line {line_no}"

                expected_prev = recomputed
                expected_seq += 1

        return True, None, f"Verified {expected_seq - 1} entries successfully."