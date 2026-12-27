from __future__ import annotations

import argparse
import os
import secrets

from photo_vault.exceptions import ValidationError
from photo_vault.security import validate_hmac_key


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Provision a 32-byte hex HMAC signing key into OS Keyring (or print for env)."
    )
    parser.add_argument("--service", default="forensic_face_system", help="OS Keyring service name.")
    parser.add_argument("--key-id", required=True, help="Key identifier (e.g., audit-hmac-v1).")
    parser.add_argument(
        "--print-env-only",
        action="store_true",
        help="Generate and print FFS_AUDIT_HMAC_KEY_HEX without writing to OS Keyring.",
    )
    args = parser.parse_args()

    key_bytes = secrets.token_bytes(32)
    validate_hmac_key(key_bytes, args.key_id)
    key_hex = key_bytes.hex()

    if args.print_env_only:
        print(f"FFS_AUDIT_HMAC_KEY_HEX={key_hex}")
        return

    try:
        import keyring  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ValidationError("Install 'keyring' to store keys in OS Keyring.") from exc

    existing = keyring.get_password(args.service, args.key_id)
    if existing is not None:
        raise RuntimeError(
            f"Key already exists in keyring for service={args.service!r}, id={args.key_id!r}. "
            "Refusing silent overwrite."
        )

    keyring.set_password(args.service, args.key_id, key_hex)
    print(f"Stored 32-byte audit HMAC key in keyring ({args.service}/{args.key_id}).")


if __name__ == "__main__":
    if os.name == "nt":
        pass
    main()