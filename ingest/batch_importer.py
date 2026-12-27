from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Set

from audit_log.logger import AuditLogger
from photo_vault.exceptions import PhotoVaultError
from photo_vault.models import StoredOriginal
from photo_vault.security import FORMAT_TO_EXTENSION, sha256_bytes
from photo_vault.vault import PhotoVault


@dataclass(frozen=True)
class ImportConfig:
    allowed_extensions: tuple[str, ...] = (".jpg", ".jpeg", ".mpo", ".png")
    checkpoint_path: Optional[Path] = None
    report_path: Optional[Path] = None


class BatchImporter:
    """Walks a dataset tree and routes every image through PhotoVault.store_original_from_file."""

    def __init__(
        self,
        vault: PhotoVault,
        audit_logger: AuditLogger,
        person_resolver: Callable[[str, str], str],
        existing_raw_hashes: Optional[Set[str]] = None,
        config: Optional[ImportConfig] = None,
    ) -> None:
        self.vault = vault
        self.audit = audit_logger
        self.person_resolver = person_resolver
        self.config = config or ImportConfig()
        self.seen_hashes: Set[str] = set(existing_raw_hashes) if existing_raw_hashes else set()

    def _load_checkpoint(self, path: Path) -> dict[str, dict]:
        if not path.exists():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        return dict(data.get("processed", {}))

    def _save_checkpoint(self, path: Path, processed: dict[str, dict]) -> None:
        from photo_vault.security import write_json_overwrite

        write_json_overwrite(path, {"processed": processed})

    def import_directory(
        self,
        dataset_root: Path,
        *,
        case_uuid: str,
        actor_id: str,
        role: str,
        session_id: str,
    ) -> dict[str, object]:
        root = Path(dataset_root)
        if not root.is_dir():
            raise FileNotFoundError(f"Dataset directory not found: {root}")

        allowed_exts = {ext.lower() for ext in self.config.allowed_extensions}
        vault_exts = set(FORMAT_TO_EXTENSION.values())
        processed = (
            self._load_checkpoint(self.config.checkpoint_path)
            if self.config.checkpoint_path
            else {}
        )

        total_files = 0
        ingested = 0
        skipped_duplicates = 0
        resumed_from_checkpoint = 0
        errors: list[dict[str, str]] = []
        records: list[dict[str, object]] = []

        for person_dir in sorted(p for p in root.iterdir() if p.is_dir()):
            person_label = person_dir.name
            person_uuid = self.person_resolver(case_uuid, person_label)

            for file_path in sorted(p for p in person_dir.rglob("*") if p.is_file()):
                ext = file_path.suffix.lower()
                if ext not in allowed_exts and ext not in vault_exts:
                    continue

                total_files += 1
                rel_key = file_path.relative_to(root).as_posix()
                if rel_key in processed:
                    resumed_from_checkpoint += 1
                    continue

                try:
                    raw_bytes = file_path.read_bytes()
                    raw_hash = sha256_bytes(raw_bytes)

                    if raw_hash in self.seen_hashes:
                        skipped_duplicates += 1
                        processed[rel_key] = {
                            "status": "duplicate",
                            "raw_sha256_hash": raw_hash,
                        }
                        self.audit.log_event(
                            actor_id=actor_id,
                            role=role,
                            session_id=session_id,
                            action="BATCH_IMPORT_DUPLICATE_SKIP",
                            target_uuid=person_uuid,
                            outcome="SKIPPED",
                            metadata={"case_uuid": case_uuid, "raw_sha256_hash": raw_hash},
                        )
                        continue

                    stored: StoredOriginal = self.vault.store_original_from_file(
                        file_path,
                        case_uuid=case_uuid,
                        person_uuid=person_uuid,
                    )
                    self.seen_hashes.add(stored.raw_sha256_hash)
                    ingested += 1
                    rec = {
                        "person_label": person_label,
                        "person_uuid": person_uuid,
                        "image_uuid": stored.image_uuid,
                        "raw_sha256_hash": stored.raw_sha256_hash,
                        "working_sha256_hash": stored.working_sha256_hash,
                        "original_relative_path": stored.original_relative_path,
                        "working_relative_path": stored.working_relative_path,
                    }
                    records.append(rec)
                    processed[rel_key] = {"status": "ingested", **rec}

                    self.audit.log_event(
                        actor_id=actor_id,
                        role=role,
                        session_id=session_id,
                        action="VAULT_STORE_ORIGINAL",
                        target_uuid=stored.image_uuid,
                        outcome="SUCCESS",
                        metadata={
                            "case_uuid": case_uuid,
                            "person_uuid": person_uuid,
                            "raw_sha256_hash": stored.raw_sha256_hash,
                            "working_sha256_hash": stored.working_sha256_hash,
                        },
                    )
                except (PhotoVaultError, OSError) as exc:
                    errors.append({"path": rel_key, "code": type(exc).__name__, "reason": str(exc)})
                    processed[rel_key] = {"status": "error", "reason": str(exc)}
                    self.audit.log_event(
                        actor_id=actor_id,
                        role=role,
                        session_id=session_id,
                        action="VAULT_STORE_ORIGINAL",
                        target_uuid=person_uuid,
                        outcome="FAILED",
                        metadata={"case_uuid": case_uuid, "error": type(exc).__name__},
                    )
                finally:
                    if self.config.checkpoint_path:
                        self._save_checkpoint(self.config.checkpoint_path, processed)

        summary: dict[str, object] = {
            "case_uuid": case_uuid,
            "total_files": total_files,
            "resumed_from_checkpoint": resumed_from_checkpoint,
            "ingested": ingested,
            "skipped_duplicates": skipped_duplicates,
            "errors": errors,
            "records": records,
        }

        self.audit.log_event(
            actor_id=actor_id,
            role=role,
            session_id=session_id,
            action="BATCH_IMPORT_COMPLETE",
            target_uuid=case_uuid,
            outcome="SUCCESS" if not errors else "COMPLETED_WITH_ERRORS",
            metadata={
                "total_files": total_files,
                "resumed_from_checkpoint": resumed_from_checkpoint,
                "ingested": ingested,
                "skipped_duplicates": skipped_duplicates,
                "error_count": len(errors),
            },
        )

        if self.config.report_path:
            from photo_vault.security import write_json_overwrite

            write_json_overwrite(self.config.report_path, summary)

        return summary