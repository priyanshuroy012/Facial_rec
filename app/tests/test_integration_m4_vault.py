from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
import uuid
from pathlib import Path

from PIL import Image

from audit_log.logger import AuditLogger
from audit_log.providers import StaticAuditSecretProvider
from audit_log.reconcile import reconcile_erasure_journals
from ingest.batch_importer import BatchImporter, ImportConfig
from photo_vault.exceptions import ErasureIncompleteError
from photo_vault.models import VaultConfig
from photo_vault.security import generate_uuid4
from photo_vault.vault import PhotoVault


def _jpeg(color=(40, 120, 220), size=(96, 96)) -> bytes:
    img = Image.new("RGB", size, color=color)
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    return buf.getvalue()


class TestIntegrationM4Vault(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.vault = PhotoVault(
            VaultConfig(vault_root=self.root / "vault", use_worker_process=False)
        )
        self.audit = AuditLogger(
            log_path=self.root / "audit" / "events.hmac.log",
            secret_provider=StaticAuditSecretProvider("audit-test-v1", os.urandom(32)),
        )
        self.case_id = generate_uuid4()

    def tearDown(self) -> None:
        for p in self.root.rglob("*"):
            if p.is_file():
                try:
                    os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
                except OSError:
                    pass
        self._tmp.cleanup()

    def test_batch_import_dedup_checkpoint_erasure_and_reconcile(self) -> None:
        dataset = self.root / "dataset" / "person_a"
        dataset.mkdir(parents=True)
        raw = _jpeg()
        (dataset / "1.jpg").write_bytes(raw)
        (dataset / "1_dup.jpg").write_bytes(raw)
        (dataset / "bad.jpg").write_bytes(b"corrupt")

        persons: dict[str, str] = {}

        def resolver(_case: str, label: str) -> str:
            return persons.setdefault(label, str(uuid.uuid4()))

        ckpt = self.root / "ckpt.json"
        importer = BatchImporter(
            vault=self.vault,
            audit_logger=self.audit,
            person_resolver=resolver,
            config=ImportConfig(checkpoint_path=ckpt),
        )
        summary = importer.import_directory(
            self.root / "dataset",
            case_uuid=self.case_id,
            actor_id="officer-9",
            role="Operator",
            session_id="sess-1",
        )
        self.assertEqual(summary["total_files"], 3)
        self.assertEqual(summary["ingested"], 1)
        self.assertEqual(summary["skipped_duplicates"], 1)
        self.assertEqual(len(summary["errors"]), 1)

        # Resume run skips all 3 via checkpoint
        resumed = importer.import_directory(
            self.root / "dataset",
            case_uuid=self.case_id,
            actor_id="officer-9",
            role="Operator",
            session_id="sess-2",
        )
        self.assertEqual(resumed["resumed_from_checkpoint"], 3)
        self.assertEqual(resumed["ingested"], 0)

        # Erase person + record tombstone + reconcile
        p_uuid = persons["person_a"]
        try:
            receipt = self.vault.erase_person(
                self.case_id,
                p_uuid,
                actor_id="admin-1",
                reason="Retention expiry",
                journal_id=generate_uuid4(),
            )
            self.audit.record_erasure_receipt(receipt, session_id="sess-3")
        except ErasureIncompleteError as exc:
            self.audit.record_erasure_error(exc, session_id="sess-3")
            raise

        report = reconcile_erasure_journals(
            self.vault.config.erasure_journal_dir,
            self.audit.log_path,
            self.vault.config.vault_root,
        )
        self.assertTrue(report.is_clean)

        chain = self.audit.verify_chain()
        self.assertTrue(chain.is_valid)
        self.assertGreater(chain.entries_verified, 0)

        # Tamper detection on external audit log
        lines = self.audit.log_path.read_text(encoding="utf-8").splitlines()
        obj = json.loads(lines[-1])
        obj["outcome"] = "FORGED"
        lines[-1] = json.dumps(obj, sort_keys=True)
        self.audit.log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertFalse(self.audit.verify_chain().is_valid)


if __name__ == "__main__":
    unittest.main()