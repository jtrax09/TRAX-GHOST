"""Module 10: Cryptography Lab — hashing, password strength, random, encoding & Fernet."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import secrets
import string
import time
import urllib.parse
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

from ghost.core.logger import record_event
from ghost.core.models import Finding, ModuleResult, Severity
from ghost.core.validators import ValidationError, validate_existing_file
from ghost.modules.base import BaseModule
from ghost.modules.files.toolkit import compute_file_hashes


class CryptographyLabModule(BaseModule):
    module_id = "crypto"
    menu_number = 10
    name = "CRYPTOGRAPHY LAB"
    description = "Hashing, comparison, secure random, password assessment, encoding & Fernet"

    @staticmethod
    def hash_text(text: str) -> dict[str, str]:
        raw = text.encode("utf-8")
        return {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sha512": hashlib.sha512(raw).hexdigest(),
            "sha1_legacy": hashlib.sha1(raw).hexdigest(),
        }

    @staticmethod
    def assess_password(password: str) -> dict[str, Any]:
        if not password:
            raise ValidationError("Password cannot be empty for assessment.")
        length = len(password)
        has_lower = any(c.islower() for c in password)
        has_upper = any(c.isupper() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_symbol = any(not c.isalnum() for c in password)
        charset = (
            (26 if has_lower else 0)
            + (26 if has_upper else 0)
            + (10 if has_digit else 0)
            + (32 if has_symbol else 0)
        )
        entropy_bits = round(length * math.log2(max(charset, 1)), 2)
        if entropy_bits >= 80 and length >= 14:
            rating = "Strong"
        elif entropy_bits >= 55 and length >= 10:
            rating = "Moderate"
        else:
            rating = "Weak"
        # Never store or return plaintext password!
        return {
            "length": length,
            "entropy_bits": entropy_bits,
            "rating": rating,
            "classes": {
                "lowercase": has_lower,
                "uppercase": has_upper,
                "digits": has_digit,
                "symbols": has_symbol,
            },
        }

    @staticmethod
    def generate_secret(length: int = 24) -> dict[str, str]:
        if length < 8 or length > 256:
            raise ValidationError("Secret length must be between 8 and 256.")
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+"
        token = "".join(secrets.choice(alphabet) for _ in range(length))
        return {
            "hex_token": secrets.token_hex(length // 2),
            "urlsafe_token": secrets.token_urlsafe(length),
            "password_candidate": token,
        }

    @staticmethod
    def _derive_fernet_key(passphrase: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=200_000,
        )
        return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))

    @classmethod
    def encrypt_text(cls, plaintext: str, passphrase: str) -> str:
        if not passphrase:
            raise ValidationError("Passphrase cannot be empty.")
        salt = secrets.token_bytes(16)
        key = cls._derive_fernet_key(passphrase, salt)
        token = Fernet(key).encrypt(plaintext.encode("utf-8"))
        # Prefix salt as hex + ':' + fernet token
        return f"{salt.hex()}:{token.decode('ascii')}"

    @classmethod
    def decrypt_text(cls, payload: str, passphrase: str) -> str:
        if ":" not in payload:
            raise ValidationError("Encrypted payload format invalid (expected salt:token).")
        salt_hex, token_str = payload.split(":", 1)
        try:
            salt = bytes.fromhex(salt_hex)
            key = cls._derive_fernet_key(passphrase, salt)
            plain = Fernet(key).decrypt(token_str.encode("ascii"))
            return plain.decode("utf-8")
        except (ValueError, InvalidToken) as exc:
            raise ValidationError("Decryption failed (wrong passphrase or corrupted payload).") from exc

    @staticmethod
    def encode_decode(action: str, value: str) -> str:
        if action == "b64_encode":
            return base64.b64encode(value.encode("utf-8")).decode("ascii")
        if action == "b64_decode":
            return base64.b64decode(value.encode("ascii"), validate=True).decode("utf-8")
        if action == "hex_encode":
            return value.encode("utf-8").hex()
        if action == "hex_decode":
            return bytes.fromhex(value).decode("utf-8")
        if action == "url_encode":
            return urllib.parse.quote(value, safe="")
        if action == "url_decode":
            return urllib.parse.unquote(value)
        raise ValidationError(f"Unsupported codec action: {action}")

    def run(
        self,
        action: str = "hash_file",
        target: str = "",
        text: str = "",
        compare_hash: str = "",
        passphrase: str = "",
        length: int = 24,
        save: bool = True,
        **kwargs: Any,
    ) -> ModuleResult:
        t0 = time.perf_counter()
        data: dict[str, Any] = {"action": action}
        findings: list[Finding] = []
        recommendations: list[str] = []
        safe_target = target or f"crypto:{action}"

        if action == "hash_file":
            file_path = validate_existing_file(target)
            hashes_dict = compute_file_hashes(file_path)
            data["hashes"] = hashes_dict
            safe_target = str(file_path)
            if compare_hash:
                clean = compare_hash.strip().lower()
                matched = any(hmac.compare_digest(v, clean) for v in hashes_dict.values())
                data["hash_match"] = matched
            findings.append(
                Finding(
                    title=f"Computed cryptographic hashes for {file_path.name}",
                    severity=Severity.INFO,
                    description="SHA-256 and SHA-512 recommended; SHA-1/MD5 provided for legacy correlation only.",
                    evidence=hashes_dict["sha256"],
                )
            )
        elif action == "hash_text":
            hashes_dict = self.hash_text(text or target)
            data["hashes"] = hashes_dict
            safe_target = "text-input"
            findings.append(
                Finding(
                    title="Computed text digest",
                    severity=Severity.INFO,
                    description="SHA-256 / SHA-512 digest generated (SHA-1 included for legacy verification).",
                    evidence=hashes_dict["sha256"],
                )
            )
        elif action == "compare":
            if not text or not compare_hash:
                raise ValidationError("Both primary and secondary hash values are required.")
            matched = hmac.compare_digest(text.strip().lower(), compare_hash.strip().lower())
            data["hash_match"] = matched
            findings.append(
                Finding(
                    title=f"Constant-time hash comparison: {'MATCH' if matched else 'NO MATCH'}",
                    severity=Severity.INFO if matched else Severity.MEDIUM,
                    description="Hashes compared using hmac.compare_digest.",
                )
            )
        elif action == "password_check":
            assessment = self.assess_password(text or target)
            data["password_assessment"] = assessment
            safe_target = "redacted-password"
            sev = Severity.INFO if assessment["rating"] == "Strong" else Severity.MEDIUM
            findings.append(
                Finding(
                    title=f"Password strength rating: {assessment['rating']}",
                    severity=sev,
                    description=f"Length {assessment['length']}, estimated entropy {assessment['entropy_bits']} bits.",
                    recommendation="Use >=14 characters with mixed classes or a Diceware passphrase.",
                )
            )
        elif action == "random":
            data["generated"] = self.generate_secret(length=length)
            safe_target = "csprng"
            save = False  # Never store generated secrets in scan history DB
        elif action == "encrypt":
            data["ciphertext"] = self.encrypt_text(text or target, passphrase)
            safe_target = "fernet-encrypt"
            save = False
        elif action == "decrypt":
            data["plaintext"] = self.decrypt_text(text or target, passphrase)
            safe_target = "fernet-decrypt"
            save = False
        elif action in {"b64_encode", "b64_decode", "hex_encode", "hex_decode", "url_encode", "url_decode"}:
            data["output"] = self.encode_decode(action, text or target)
            safe_target = f"codec:{action}"
        else:
            raise ValidationError(f"Unsupported crypto action: {action}")

        duration = round((time.perf_counter() - t0) * 1000, 2)
        res = ModuleResult(
            module_id=self.module_id,
            module_name=self.name,
            target=safe_target,
            summary=f"Crypto Lab action '{action}' completed",
            data=data,
            findings=findings,
            recommendations=recommendations,
            duration_ms=duration,
        )
        if save:
            self.db.save_scan_result(res, target_type="crypto", offline_mode=self.config.offline_mode)
            record_event(self.db, "INFO", self.module_id, res.summary)
        return res

    def run_interactive(self, console: Console) -> ModuleResult | None:
        action = Prompt.ask(
            "Select action",
            choices=[
                "hash_file",
                "hash_text",
                "compare",
                "password_check",
                "random",
                "encrypt",
                "decrypt",
                "b64_encode",
                "b64_decode",
            ],
            default="hash_file",
        )
        kwargs: dict[str, Any] = {"action": action}
        if action == "hash_file":
            kwargs["target"] = Prompt.ask("Enter file path")
        elif action == "hash_text":
            kwargs["text"] = Prompt.ask("Enter text to hash")
        elif action == "compare":
            kwargs["text"] = Prompt.ask("Enter first hash")
            kwargs["compare_hash"] = Prompt.ask("Enter second hash")
        elif action == "password_check":
            kwargs["text"] = Prompt.ask("Enter password to assess (not stored)", password=True)
        elif action == "random":
            kwargs["length"] = int(Prompt.ask("Token length (8-256)", default="24"))
        elif action in {"encrypt", "decrypt"}:
            kwargs["text"] = Prompt.ask("Enter input text/payload")
            kwargs["passphrase"] = Prompt.ask("Enter passphrase", password=True)
        else:
            kwargs["text"] = Prompt.ask("Enter input string")

        res = self.run(**kwargs)
        table = Table(title=f"Cryptography Lab — {action}", border_style="green")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="white")
        for k, v in res.data.items():
            table.add_row(k, str(v))
        console.print(table)
        return res
