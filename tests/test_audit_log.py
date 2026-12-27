from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from audit_log.logger import AuditLogger
from audit_log.providers import AuditKeyError, EnvAuditSecretProvider, StaticAuditSecretProvider


class TestAuditLog(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.log_path = self.root / "events.hmac.log"
        self.key = os.urandom(32)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_chain_verify_and_tamper_detection(self) -> None:
        logger = AuditLogger(
            self.log_path,
            StaticAuditSecretProvider("audit-v1", self.key),
        )
        logger.log_event(
            actor_id="op-1",
            role="Operator",
            session_id="s-1",
            action="INGEST",
            target_uuid="11111111-1111-4111-8111-111111111111",
            outcome="SUCCESS",
        )
        logger.log_event(
            actor_id="op-1",
            role="Operator",
            session_id="s-1",
            action="VERIFY",
            target_uuid="11111111-1111-4111-8111-111111111111",
            outcome="SUCCESS",
        )

        report = logger.verify_chain()
        self.assertTrue(report.is_valid)
        self.assertEqual(report.entries_verified, 2)

        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[0])
        tampered["outcome"] = "TAMPERED"
        lines[0] = json.dumps(tampered, sort_keys=True)
        self.log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        broken = logger.verify_chain()
        self.assertFalse(broken.is_valid)
        self.assertEqual(broken.first_error_line, 1)

    def test_env_provider_fails_loud_when_missing(self) -> None:
        env_var = "FFS_TEST_AUDIT_KEY_HEX"
        os.environ.pop(env_var, None)
        with self.assertRaises(AuditKeyError):
            AuditLogger(self.log_path, EnvAuditSecretProvider("audit-v1", env_var=env_var))


if __name__ == "__main__":
    unittest.main()