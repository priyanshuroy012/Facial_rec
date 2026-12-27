import io
import json
import os
import stat
import uuid
from pathlib import Path

import pytest
from PIL import Image

from app.security.audit_logger import AuditLogger
from app.storage.batch_importer import BatchImporter
from app.storage.photo_vault import PhotoVault, VaultSecurityError


def _make_jpeg_bytes(color=(120, 80, 200), size=(64, 64)) -> bytes:
    img = Image.new("RGB", size, color=color)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=95)
    return buf.getvalue()


@pytest.fixture
def env_setup(tmp_path: Path):
    audit_path = tmp_path / "audit" / "events.hmac.log"
    logger = AuditLogger(log_path=str(audit_path), secret_key=os.urandom(32))
    vault = PhotoVault(
        originals_root=str(tmp_path / "originals"),
        derivatives_root=str(tmp_path / "derivatives"),
        audit_logger=logger,
    )
    return tmp_path, logger, vault


def test_audit_chain_and_tamper_detection(env_setup):
    _, logger, _ = env_setup
    case_id = str(uuid.uuid4())

    logger.log_event("op_1", "Operator", "CASE_CREATE", case_id, "SUCCESS")
    logger.log_event("op_1", "Operator", "IMAGE_READ", case_id, "SUCCESS")

    ok, broken, _ = logger.verify_chain()
    assert ok is True
    assert broken is None

    # Tamper with line 2
    lines = logger.log_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["outcome"] = "TAMPERED"
    lines[1] = json.dumps(tampered, sort_keys=True)
    logger.log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, broken, _ = logger.verify_chain()
    assert ok is False
    assert broken == 2


def test_vault_exif_strip_readonly_and_dedup(env_setup):
    _, logger, vault = env_setup
    case_id = str(uuid.uuid4())
    person_id = str(uuid.uuid4())

    raw = _make_jpeg_bytes(color=(10, 200, 30))
    res1 = vault.ingest_image(raw, case_id, person_id, actor_id="op_1")
    assert res1["is_duplicate"] is False
    assert res1["image_uuid"] is not None

    saved_path = Path(str(res1["storage_path"]))
    assert saved_path.exists()
    # Read-only bit check
    assert not (saved_path.stat().st_mode & stat.S_IWRITE)

    # Confirm EXIF is empty on saved PNG
    with Image.open(saved_path) as saved_img:
        assert saved_img.format == "PNG"
        assert len(saved_img.getexif()) == 0

    # Duplicate check
    seen = {str(res1["raw_sha256_hash"])}
    res2 = vault.ingest_image(
        raw, case_id, person_id, actor_id="op_1", existing_hashes=seen
    )
    assert res2["is_duplicate"] is True
    assert res2["image_uuid"] is None

    ok, _, _ = logger.verify_chain()
    assert ok is True


def test_vault_rejects_bad_format_and_size(env_setup):
    _, _, vault = env_setup
    case_id = str(uuid.uuid4())
    person_id = str(uuid.uuid4())

    with pytest.raises(VaultSecurityError):
        vault.ingest_image(b"not-an-image", case_id, person_id, actor_id="op_1")

    with pytest.raises(VaultSecurityError):
        vault.ingest_image(
            b"x" * (10 * 1024 * 1024 + 1), case_id, person_id, actor_id="op_1"
        )


def test_vault_atomic_erasure(env_setup):
    _, logger, vault = env_setup
    case_id = str(uuid.uuid4())
    person_id = str(uuid.uuid4())

    res = vault.ingest_image(_make_jpeg_bytes(), case_id, person_id, actor_id="op_1")
    saved_path = Path(str(res["storage_path"]))
    assert saved_path.exists()

    deleted = vault.delete_person_vault(case_id, person_id, actor_id="admin_1")
    assert str(saved_path) in deleted
    assert not saved_path.exists()

    ok, _, _ = logger.verify_chain()
    assert ok is True


def test_batch_importer_skips_duplicates_and_reports_errors(env_setup):
    tmp_path, logger, vault = env_setup
    dataset = tmp_path / "sample_dataset"
    p1 = dataset / "person_alpha"
    p1.mkdir(parents=True)

    img_bytes = _make_jpeg_bytes(color=(255, 0, 0))
    (p1 / "photo_1.jpg").write_bytes(img_bytes)
    (p1 / "photo_1_copy.jpg").write_bytes(img_bytes)  # duplicate
    (p1 / "corrupt.jpg").write_bytes(b"corrupted-data")

    person_map = {}

    def fake_resolver(case_uuid: str, label: str) -> str:
        if label not in person_map:
            person_map[label] = str(uuid.uuid4())
        return person_map[label]

    importer = BatchImporter(vault=vault, person_resolver=fake_resolver)
    report_file = tmp_path / "import_report.json"
    summary = importer.import_directory(
        dataset_root=str(dataset),
        case_uuid=str(uuid.uuid4()),
        actor_id="op_1",
        report_path=str(report_file),
    )

    assert summary["total_files"] == 3
    assert summary["ingested"] == 1
    assert summary["skipped_duplicates"] == 1
    assert len(summary["errors"]) == 1
    assert report_file.exists()

    ok, _, _ = logger.verify_chain()
    assert ok is True