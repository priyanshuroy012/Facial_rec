import hashlib
import io
import os
import shutil
import stat
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Set

from PIL import Image, ImageOps

from app.security.audit_logger import AuditLogger

# Decompression-bomb and upload limits
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_IMAGE_PIXELS = 25_000_000      # 25 MP cap (~5000x5000)
ALLOWED_FORMATS = {"JPEG", "PNG"}

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


class VaultSecurityError(ValueError):
    """Raised when an uploaded image fails size, format, or safety checks."""


class PhotoVault:
    """UUID-partitioned immutable vault with EXIF stripping and SHA-256 hashing."""

    def __init__(
        self,
        originals_root: str = "data/originals",
        derivatives_root: str = "data/derivatives",
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        self.originals_root = Path(originals_root)
        self.derivatives_root = Path(derivatives_root)
        self.originals_root.mkdir(parents=True, exist_ok=True)
        self.derivatives_root.mkdir(parents=True, exist_ok=True)
        self.audit = audit_logger or AuditLogger()

    @staticmethod
    def _validate_uuid(value: str, label: str) -> str:
        try:
            return str(uuid.UUID(value))
        except ValueError as exc:
            raise VaultSecurityError(f"Invalid {label} UUID: {value}") from exc

    @staticmethod
    def _set_read_only(path: Path) -> None:
        # Works on both Linux (0o444) and Windows (removes write bit)
        os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)

    @staticmethod
    def _make_writable(path: Path) -> None:
        if path.exists():
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)

    def _sanitize_to_png_bytes(self, file_bytes: bytes) -> tuple[bytes, int, int]:
        if len(file_bytes) > MAX_FILE_BYTES:
            raise VaultSecurityError("File exceeds 10 MB size limit.")
        if not file_bytes:
            raise VaultSecurityError("Uploaded file is empty.")

        try:
            with Image.open(io.BytesIO(file_bytes)) as img:
                if img.format not in ALLOWED_FORMATS:
                    raise VaultSecurityError(f"Unsupported image format: {img.format}")

                width, height = img.size
                if width * height > MAX_IMAGE_PIXELS:
                    raise VaultSecurityError("Image dimensions exceed safety limit.")

                # Apply EXIF orientation before stripping metadata
                img = ImageOps.exif_transpose(img)
                # Convert to clean RGB pixel buffer (drops EXIF, comments, ICC, etc.)
                clean_img = Image.new("RGB", img.size)
                clean_img.paste(img.convert("RGB"))

                out_buf = io.BytesIO()
                clean_img.save(out_buf, format="PNG", optimize=True)
                return out_buf.getvalue(), width, height
        except Image.DecompressionBombError as exc:
            raise VaultSecurityError("Decompression bomb detected.") from exc
        except VaultSecurityError:
            raise
        except Exception as exc:
            raise VaultSecurityError(f"Invalid or corrupted image file: {exc}") from exc

    def ingest_image(
        self,
        file_bytes: bytes,
        case_uuid: str,
        person_uuid: str,
        actor_id: str,
        role: str = "Operator",
        existing_hashes: Optional[Set[str]] = None,
    ) -> Dict[str, object]:
        """Sanitizes, hashes, and saves an immutable original image."""
        case_id = self._validate_uuid(case_uuid, "case_uuid")
        person_id = self._validate_uuid(person_uuid, "person_uuid")

        clean_png, width, height = self._sanitize_to_png_bytes(file_bytes)
        raw_sha256 = hashlib.sha256(clean_png).hexdigest()

        if existing_hashes is not None and raw_sha256 in existing_hashes:
            self.audit.log_event(
                actor_id=actor_id,
                role=role,
                action="IMAGE_INGEST_DUPLICATE",
                target_uuid=person_id,
                outcome="SKIPPED",
                metadata={"case_uuid": case_id, "raw_sha256_hash": raw_sha256},
            )
            return {
                "image_uuid": None,
                "storage_path": None,
                "raw_sha256_hash": raw_sha256,
                "width": width,
                "height": height,
                "is_duplicate": True,
            }

        image_id = str(uuid.uuid4())
        target_dir = self.originals_root / case_id / person_id
        target_dir.mkdir(parents=True, exist_ok=True)
        target_path = target_dir / f"{image_id}.png"

        with target_path.open("wb") as f:
            f.write(clean_png)
        self._set_read_only(target_path)

        self.audit.log_event(
            actor_id=actor_id,
            role=role,
            action="IMAGE_INGEST",
            target_uuid=image_id,
            outcome="SUCCESS",
            metadata={
                "case_uuid": case_id,
                "person_uuid": person_id,
                "raw_sha256_hash": raw_sha256,
            },
        )

        return {
            "image_uuid": image_id,
            "storage_path": str(target_path),
            "raw_sha256_hash": raw_sha256,
            "width": width,
            "height": height,
            "is_duplicate": False,
        }

    def delete_person_vault(
        self,
        case_uuid: str,
        person_uuid: str,
        actor_id: str,
        role: str = "Administrator",
    ) -> List[str]:
        """Deletes all original and derivative files for a person (for atomic erasure)."""
        case_id = self._validate_uuid(case_uuid, "case_uuid")
        person_id = self._validate_uuid(person_uuid, "person_uuid")
        deleted_paths: List[str] = []

        for root in (self.originals_root, self.derivatives_root):
            person_dir = root / case_id / person_id
            if not person_dir.exists():
                continue
            for file_path in person_dir.rglob("*"):
                if file_path.is_file():
                    self._make_writable(file_path)
                    deleted_paths.append(str(file_path))
            shutil.rmtree(person_dir)

        self.audit.log_event(
            actor_id=actor_id,
            role=role,
            action="VAULT_PERSON_ERASURE",
            target_uuid=person_id,
            outcome="TOMBSTONED",
            metadata={"case_uuid": case_id, "deleted_count": len(deleted_paths)},
        )
        return deleted_paths