import json
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

from app.storage.photo_vault import PhotoVault, VaultSecurityError

ALLOWED_EXTENSIONS = {".jpg", ".jpeg", ".png"}


class BatchImporter:
    """
    Walks a dataset directory structured as:
        dataset_root/
          <person_label_1>/
            img1.jpg
            img2.png
          <person_label_2>/
            ...
    Routes every file through PhotoVault.ingest_image() so EXIF stripping,
    decompression-bomb guards, SHA-256 deduplication, and HMAC audit logging
    are never bypassed.
    """

    def __init__(
        self,
        vault: PhotoVault,
        person_resolver: Callable[[str, str], str],
        existing_hashes: Optional[Set[str]] = None,
    ) -> None:
        """
        Args:
            vault: Configured PhotoVault instance.
            person_resolver: Callback (case_uuid, person_label) -> person_uuid.
                             Provided by Member 1's DB layer (creates or fetches
                             the person record and returns its UUIDv4).
            existing_hashes: Optional set of raw_sha256_hash values already in DB.
        """
        self.vault = vault
        self.person_resolver = person_resolver
        self.seen_hashes: Set[str] = set(existing_hashes) if existing_hashes else set()

    def import_directory(
        self,
        dataset_root: str,
        case_uuid: str,
        actor_id: str,
        role: str = "Operator",
        report_path: Optional[str] = None,
    ) -> Dict[str, object]:
        root = Path(dataset_root)
        if not root.exists() or not root.is_dir():
            raise FileNotFoundError(f"Dataset directory not found: {dataset_root}")

        summary: Dict[str, object] = {
            "case_uuid": case_uuid,
            "total_files": 0,
            "ingested": 0,
            "skipped_duplicates": 0,
            "errors": [],
            "records": [],
        }

        errors: List[Dict[str, str]] = []
        records: List[Dict[str, object]] = []

        for person_dir in sorted(p for p in root.iterdir() if p.is_dir()):
            person_label = person_dir.name
            person_uuid = self.person_resolver(case_uuid, person_label)

            for file_path in sorted(p for p in person_dir.rglob("*") if p.is_file()):
                if file_path.suffix.lower() not in ALLOWED_EXTENSIONS:
                    continue

                summary["total_files"] = int(summary["total_files"]) + 1

                try:
                    file_bytes = file_path.read_bytes()
                    result = self.vault.ingest_image(
                        file_bytes=file_bytes,
                        case_uuid=case_uuid,
                        person_uuid=person_uuid,
                        actor_id=actor_id,
                        role=role,
                        existing_hashes=self.seen_hashes,
                    )

                    if result["is_duplicate"]:
                        summary["skipped_duplicates"] = (
                            int(summary["skipped_duplicates"]) + 1
                        )
                    else:
                        self.seen_hashes.add(str(result["raw_sha256_hash"]))
                        summary["ingested"] = int(summary["ingested"]) + 1
                        records.append(
                            {
                                "person_label": person_label,
                                "person_uuid": person_uuid,
                                "source_file": str(file_path),
                                **result,
                            }
                        )

                except (VaultSecurityError, OSError) as exc:
                    errors.append({"path": str(file_path), "reason": str(exc)})

        summary["errors"] = errors
        summary["records"] = records

        self.vault.audit.log_event(
            actor_id=actor_id,
            role=role,
            action="BATCH_IMPORT_COMPLETE",
            target_uuid=case_uuid,
            outcome="SUCCESS" if not errors else "COMPLETED_WITH_ERRORS",
            metadata={
                "total_files": summary["total_files"],
                "ingested": summary["ingested"],
                "skipped_duplicates": summary["skipped_duplicates"],
                "error_count": len(errors),
            },
        )

        if report_path:
            out = Path(report_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(summary, indent=2), encoding="utf-8")

        return summary