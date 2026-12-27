from __future__ import annotations

import io
import os
import stat
import tempfile
import unittest
import uuid
from pathlib import Path

from PIL import Image

from audit_log.logger import AuditLogger
from audit_log.providers import StaticAuditSecretProvider
from ingest.batch_importer import BatchImporter, ImportConfig
from photo_vault.models import VaultConfig
from photo_vault.security import generate_uuid4
from photo_vault.vault import PhotoVault


def _jpeg_bytes(color=(10, 20, 30)) -> bytes:
    img = Image.new("RGB", (64, 64), color=color)
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    return buf.getvalue()


class TestBatchImporter(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.vault = PhotoVault(
            VaultConfig(vault_root=self.root / "vault", use_worker_process=False)
        )
        self.audit = AuditLogger(
            self.root / "audit" / "events.hmac.log",
            StaticAuditSecretProvider("audit-v1", os.urandom(32)),
        )

    def tearDown(self) -> None:
        for p in self.root.rglob("*"):
            if p.is_file():
                try:
                    os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
                except OSError:
                    pass
        self._tmp.cleanup()

    def test_dedup_and_error_reporting(self) -> None:
        ds = self.root / "dataset" / "subj_1"
        ds.mkdir(parents=True)
        raw = _jpeg_bytes()
        (ds / "a.jpg").write_bytes(raw)
        (ds / "a_dup.jpg").write_bytes(raw)
        (ds / "bad.jpg").write_bytes(b"not-an-image")

        report_path = self.root / "report.json"
        importer = BatchImporter(
            vault=self.vault,
            audit_logger=self.audit,
            person_resolver=lambda _c, _label: str(uuid.uuid4()),
            config=ImportConfig(report_path=report_path),
        )
        summary = importer.import_directory(
            self.root / "dataset",
            case_uuid=generate_uuid4(),
            actor_id="op-1",
            role="Operator",
            session_id="sess-1",
        )
        self.assertEqual(summary["total_files"], 3)
        self.assertEqual(summary["ingested"], 1)
        self.assertEqual(summary["skipped_duplicates"], 1)
        self.assertEqual(len(summary["errors"]), 1)
        self.assertTrue(report_path.is_file())


if __name__ == "__main__":
    unittest.main()