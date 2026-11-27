"""Normalization, deduplication, false-positive filtering, and confidence scoring."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from ghost.osint.models import (
    ConfidenceLevel,
    NormalizedFinding,
    VerificationStatus,
)


FALSE_POSITIVE_PATTERNS = (
    re.compile(r"page\s+not\s+found", re.IGNORECASE),
    re.compile(r"user\s+does\s+not\s+exist", re.IGNORECASE),
    re.compile(r"this\s+page\s+doesn['’]?t\s+exist", re.IGNORECASE),
    re.compile(r"404\s+not\s+found", re.IGNORECASE),
    re.compile(r"account\s+suspended", re.IGNORECASE),
)

USERNAME_DISCLAIMER = "A username match is not proof of identity."
LINK_DISCLAIMER = "Do not automatically assume two records belong to the same individual."


def filter_false_positives(findings: list[NormalizedFinding]) -> tuple[list[NormalizedFinding], int]:
    """Filter obvious false positives while preserving scan_error/rate_limited notices."""
    kept: list[NormalizedFinding] = []
    removed = 0
    for f in findings:
        if f.verification_status in (
            VerificationStatus.SCAN_ERROR,
            VerificationStatus.RATE_LIMITED,
            VerificationStatus.NO_RESULT,
        ):
            kept.append(f)
            continue
        blob = f"{f.finding_title} {f.summary} {f.error_or_limitation}".strip()
        if any(p.search(blob) for p in FALSE_POSITIVE_PATTERNS):
            removed += 1
            continue
        # Reject malformed URLs on profile findings
        if f.finding_category == "username" and f.public_source_url:
            parsed = urlparse(f.public_source_url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                removed += 1
                continue
        kept.append(f)
    return kept, removed


def _canonical_dedup_key(f: NormalizedFinding) -> tuple[str, str, str]:
    url_norm = f.public_source_url.strip().rstrip("/").lower() if f.public_source_url else ""
    title_norm = f.finding_title.strip().lower()
    if url_norm and f.finding_category in {"username", "website", "url"}:
        return (f.finding_category, url_norm, "")
    return (f.finding_category, title_norm, url_norm)


def normalize_and_deduplicate(
    findings: list[NormalizedFinding],
    investigation_id: int | None = None,
) -> tuple[list[NormalizedFinding], dict[str, int]]:
    """Deduplicate across engines, attach disclaimers, and elevate multi-source confidence."""
    filtered, fp_removed = filter_false_positives(findings)
    merged: dict[tuple[str, str, str], NormalizedFinding] = {}
    duplicates_merged = 0

    for item in filtered:
        if investigation_id is not None:
            item.investigation_id = investigation_id
        if item.engine_name and item.engine_name not in item.sources:
            item.sources.append(item.engine_name)

        if item.finding_category == "username" and USERNAME_DISCLAIMER not in item.error_or_limitation:
            item.error_or_limitation = (
                f"{item.error_or_limitation} | {USERNAME_DISCLAIMER}".strip(" |")
            )
        elif item.finding_category == "link" and LINK_DISCLAIMER not in item.error_or_limitation:
            item.error_or_limitation = (
                f"{item.error_or_limitation} | {LINK_DISCLAIMER}".strip(" |")
            )

        key = _canonical_dedup_key(item)
        if key not in merged:
            merged[key] = item
            continue

        duplicates_merged += 1
        existing = merged[key]
        for src in item.sources:
            if src not in existing.sources:
                existing.sources.append(src)
        # Multiple independent engines confirming the same URL/entity elevate confidence
        if (
            existing.verification_status == VerificationStatus.POSSIBLE_MATCH
            and len(existing.sources) >= 2
        ):
            existing.confidence_score = min(0.9, max(existing.confidence_score, 0.75))
            existing.confidence_level = ConfidenceLevel.HIGH
        if not existing.evidence_reference and item.evidence_reference:
            existing.evidence_reference = item.evidence_reference

    result = list(merged.values())
    stats = {
        "input_count": len(findings),
        "false_positives_filtered": fp_removed,
        "duplicates_merged": duplicates_merged,
        "normalized_count": len(result),
    }
    return result, stats
