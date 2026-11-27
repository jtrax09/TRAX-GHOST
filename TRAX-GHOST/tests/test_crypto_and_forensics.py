"""Tests for File Toolkit, Cryptography Lab, and Digital Forensics."""

from __future__ import annotations

from pathlib import Path

import pytest

from ghost.core.bootstrap import AppContext
from ghost.core.validators import ValidationError


def test_file_toolkit_inspection_and_comparison(
    isolated_ctx: AppContext, tmp_path: Path
) -> None:
    f1 = tmp_path / "alpha.png"
    f1.write_bytes(b"\x89PNG\r\n\x1a\n" + b"payload-data")
    f2 = tmp_path / "beta.bin"
    f2.write_bytes(b"\x89PNG\r\n\x1a\n" + b"payload-data")

    mod = isolated_ctx.registry.get("files")
    res = mod.run(path=str(f1), compare_path=str(f2))
    assert res.data["signature_type"] == "PNG Image"
    assert res.data["files_identical"] is True

    # Integrity verification pass & fail
    sha256 = res.data["hashes"]["sha256"]
    ok_res = mod.run(path=str(f1), expected_hash=sha256)
    assert ok_res.data["integrity_match"] is True

    bad_res = mod.run(path=str(f1), expected_hash="0" * 64)
    assert bad_res.data["integrity_match"] is False

    # Directory analysis
    dir_res = mod.run(path=str(tmp_path))
    assert dir_res.data["entry_count"] >= 2


def test_crypto_lab_hash_password_and_fernet(
    isolated_ctx: AppContext, tmp_path: Path
) -> None:
    mod = isolated_ctx.registry.get("crypto")
    sample = tmp_path / "secret.txt"
    sample.write_text("TRAX GHOST", encoding="utf-8")

    h_res = mod.run(action="hash_file", target=str(sample))
    assert len(h_res.data["hashes"]["sha256"]) == 64
    assert len(h_res.data["hashes"]["sha512"]) == 128

    pw_res = mod.run(action="password_check", text="Tr@xGh0st!2026#Sec")
    assert pw_res.data["password_assessment"]["rating"] == "Strong"

    enc = mod.run(action="encrypt", text="sensitive payload", passphrase="master-pass")
    cipher = enc.data["ciphertext"]
    dec = mod.run(action="decrypt", text=cipher, passphrase="master-pass")
    assert dec.data["plaintext"] == "sensitive payload"

    with pytest.raises(ValidationError):
        mod.run(action="decrypt", text=cipher, passphrase="wrong-pass")


def test_digital_forensics_read_only_preservation(
    isolated_ctx: AppContext, tmp_path: Path
) -> None:
    evidence = tmp_path / "artifact.pdf"
    original_bytes = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"
    evidence.write_bytes(original_bytes)

    mod = isolated_ctx.registry.get("forensics")
    res = mod.run(evidence_path=str(evidence), case_id="CASE-TEST")
    assert res.data["read_only_preserved"] is True
    assert res.data["signature"] == "PDF Document"
    assert evidence.read_bytes() == original_bytes

    verified = mod.run(
        evidence_path=str(evidence),
        baseline_sha256=res.data["hashes"]["sha256"],
    )
    assert verified.data["integrity_verified"] is True
