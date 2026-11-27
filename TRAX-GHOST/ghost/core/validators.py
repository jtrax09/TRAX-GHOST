"""Input validation utilities for targets, files, ports, and hashes."""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from urllib.parse import urlparse


DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
HOSTNAME_REGEX = re.compile(
    r"^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)
HEX_REGEX = re.compile(r"^[0-9a-fA-F]+$")


class ValidationError(ValueError):
    """Raised when user-supplied input fails validation."""


def validate_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError("IP address cannot be empty.")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address: {value!r}") from exc


def validate_cidr(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError("CIDR network cannot be empty.")
    try:
        return ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValidationError(f"Invalid CIDR network: {value!r}") from exc


def validate_domain(value: str) -> str:
    cleaned = value.strip().rstrip(".").lower()
    if not cleaned or not DOMAIN_REGEX.match(cleaned):
        raise ValidationError(f"Invalid domain name: {value!r}")
    return cleaned


def validate_host(value: str) -> str:
    cleaned = value.strip().rstrip(".")
    if not cleaned:
        raise ValidationError("Host cannot be empty.")
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass
    if not HOSTNAME_REGEX.match(cleaned):
        raise ValidationError(f"Invalid hostname or IP: {value!r}")
    return cleaned.lower()


def validate_url(value: str, default_scheme: str = "https") -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError("URL cannot be empty.")
    if "://" not in cleaned:
        cleaned = f"{default_scheme}://{cleaned}"
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValidationError(
            f"Unsupported URL scheme {parsed.scheme!r}. Only http and https are allowed."
        )
    if not parsed.netloc or not parsed.hostname:
        raise ValidationError(f"Invalid URL: {value!r}")
    return cleaned


def validate_port_spec(spec: str, max_ports: int = 1024) -> list[int]:
    cleaned = spec.strip()
    if not cleaned:
        raise ValidationError("Port specification cannot be empty.")

    ports: set[int] = set()
    for part in cleaned.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            pieces = token.split("-", 1)
            if len(pieces) != 2 or not pieces[0].isdigit() or not pieces[1].isdigit():
                raise ValidationError(f"Invalid port range: {token!r}")
            start, end = int(pieces[0]), int(pieces[1])
            if start < 1 or end > 65535 or start > end:
                raise ValidationError(f"Port range out of bounds (1-65535): {token!r}")
            if (end - start + 1) > max_ports:
                raise ValidationError(
                    f"Port range {token!r} exceeds authorized scan cap of {max_ports} ports."
                )
            ports.update(range(start, end + 1))
        else:
            if not token.isdigit():
                raise ValidationError(f"Invalid port number: {token!r}")
            port = int(token)
            if port < 1 or port > 65535:
                raise ValidationError(f"Port out of range (1-65535): {port}")
            ports.add(port)

    if not ports:
        raise ValidationError("No valid ports parsed.")
    if len(ports) > max_ports:
        raise ValidationError(
            f"Total port count ({len(ports)}) exceeds authorized limit ({max_ports})."
        )
    return sorted(ports)


def validate_existing_file(path_str: str) -> Path:
    cleaned = path_str.strip().strip('"').strip("'")
    if not cleaned:
        raise ValidationError("File path cannot be empty.")
    path = Path(cleaned).expanduser()
    if not path.exists():
        raise ValidationError(f"File not found: {path}")
    if not path.is_file():
        raise ValidationError(f"Path is not a regular file: {path}")
    if not os.access(path, os.R_OK):
        raise ValidationError(f"File is not readable: {path}")
    return path.resolve()


def validate_existing_path(path_str: str) -> Path:
    cleaned = path_str.strip().strip('"').strip("'")
    if not cleaned:
        raise ValidationError("Path cannot be empty.")
    path = Path(cleaned).expanduser()
    if not path.exists():
        raise ValidationError(f"Path not found: {path}")
    return path.resolve()


def validate_hex_hash(value: str) -> str:
    cleaned = value.strip().lower()
    if not cleaned or not HEX_REGEX.match(cleaned):
        raise ValidationError("Hash must be a valid hexadecimal string.")
    if len(cleaned) not in {32, 40, 56, 64, 96, 128}:
        raise ValidationError(
            f"Unexpected hash length ({len(cleaned)} chars). Expected MD5/SHA-1/SHA-256/SHA-512."
        )
    return cleaned
