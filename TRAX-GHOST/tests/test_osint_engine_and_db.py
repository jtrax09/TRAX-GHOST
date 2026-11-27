"""Unit & integration tests for OSINT Database migrations, EngineManager, parsing, normalization, and reports."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from PIL import Image
from sqlalchemy import inspect

from ghost.core.bootstrap import AppContext
from ghost.osint.db.repository import OSINTRepository
from ghost.osint.db.session import OSINTDatabase
from ghost.osint.engine_manager import EngineManager
from ghost.osint.engines.domain import CrtShEngine
from ghost.osint.engines.image_forensics import ExifToolEngine
from ghost.osint.engines.link_analysis import GephiEngine, MaltegoEngine, build_investigation_graph
from ghost.osint.engines.username import MaigretEngine, SherlockEngine, SocialAnalyzerEngine
from ghost.osint.models import ConfidenceLevel, EngineStatus, NormalizedFinding, VerificationStatus
from ghost.osint.normalizer import filter_false_positives, normalize_and_deduplicate
from ghost.osint.orchestrator import InvestigationOrchestrator
from ghost.osint.reports import export_osint_report


def test_alembic_migrations_preserve_existing_tables(isolated_ctx: AppContext) -> None:
    osint_db = OSINTDatabase(
        db_path=isolated_ctx.config.db_path,
        root_dir=isolated_ctx.config.root_dir,
    )
    insp = inspect(osint_db.engine)
    tables = set(insp.get_table_names())

    # Existing core CLI tables preserved
    assert {"scan_history", "scan_results", "reports", "activity_logs", "settings"}.issubset(tables)

    # All 8 new OSINT tables created
    expected_osint = {
        "osint_investigations",
        "osint_engines",
        "osint_findings",
        "osint_sources",
        "osint_evidence",
        "osint_reports",
        "osint_api_settings",
        "osint_execution_logs",
    }
    assert expected_osint.issubset(tables)

    # Verify original SQLite connection still works cleanly
    with sqlite3.connect(isolated_ctx.config.db_path) as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
        assert cnt >= 16


def test_engine_manager_availability_licenses_and_test_exec(isolated_ctx: AppContext) -> None:
    osint_db = OSINTDatabase(db_path=isolated_ctx.config.db_path, root_dir=isolated_ctx.config.root_dir)
    repo = OSINTRepository(osint_db)
    mgr = EngineManager(isolated_ctx.config, repo)

    avail = mgr.check_all(sync_db=True)
    assert len(avail) == 35
    for item in avail:
        assert item.license_name
        assert item.official_repo.startswith("https://")
        assert item.install_instructions

    # Built-in link exporters should always be ready
    gephi_test = mgr.test_engine("gephi")
    assert gephi_test["available"] is True
    assert gephi_test["status"] == "ready"

    # API-key engines cleanly report api_key_required when unconfigured
    vt = mgr.get("virustotal")
    assert vt is not None
    vt_av = vt.check_availability()
    assert vt_av.status in {EngineStatus.API_KEY_REQUIRED, EngineStatus.READY}


def test_third_party_output_parsers_and_normalizer(isolated_ctx: AppContext) -> None:
    osint_db = OSINTDatabase(db_path=isolated_ctx.config.db_path, root_dir=isolated_ctx.config.root_dir)
    repo = OSINTRepository(osint_db)

    # Sherlock text output parser
    sherlock = SherlockEngine(isolated_ctx.config, repo)
    sh_findings = sherlock.parse_output(
        "[+] GitHub: https://github.com/octocat\n[-] Twitter: Not Found",
        "octocat",
    )
    assert len(sh_findings) == 1
    assert sh_findings[0].public_source_url == "https://github.com/octocat"

    # Maigret JSON parser
    maigret = MaigretEngine(isolated_ctx.config, repo)
    mg_findings = maigret.parse_json_report(
        {
            "GitHub": {
                "url_user": "https://github.com/octocat",
                "status": {"status": "Claimed"},
            },
            "GitLab": {
                "url_user": "https://gitlab.com/octocat",
                "status": {"status": "Claimed"},
            },
        },
        "octocat",
    )
    assert len(mg_findings) == 2

    # Social Analyzer JSON parser
    sa = SocialAnalyzerEngine(isolated_ctx.config, repo)
    sa_findings = sa.parse_json_output(
        json.dumps({"detected": [{"title": "GitLab", "link": "https://gitlab.com/octocat", "rate": 85}]}),
        "octocat",
    )
    assert len(sa_findings) == 1

    # False-positive filtering (login redirects / placeholder error text)
    fp = NormalizedFinding(
        investigation_id=1,
        engine_name="Sherlock",
        finding_category="username",
        finding_title="Placeholder Account",
        public_source_url="https://example.com/login?next=/octocat",
        verification_status=VerificationStatus.POSSIBLE_MATCH,
        confidence_level=ConfidenceLevel.MEDIUM,
        confidence_score=0.5,
        summary="This page doesn't exist",
    )
    kept, dropped = filter_false_positives([fp])
    assert len(kept) == 0 and dropped == 1

    # Deduplication merges GitHub from Sherlock + Maigret and GitLab from Maigret + Social Analyzer
    combined = sh_findings + mg_findings + sa_findings + [fp]
    normalized, stats = normalize_and_deduplicate(combined, investigation_id=1)
    assert stats["false_positives_filtered"] == 1
    assert stats["duplicates_merged"] == 2
    assert stats["normalized_count"] == 2
    github_finding = [f for f in normalized if "github.com" in f.public_source_url][0]
    assert len(github_finding.sources) == 2
    assert "A username match is not proof of identity." in github_finding.error_or_limitation


def test_crtsh_parser_exif_pillow_and_reports(tmp_path: Path, isolated_ctx: AppContext) -> None:
    osint_db = OSINTDatabase(db_path=isolated_ctx.config.db_path, root_dir=isolated_ctx.config.root_dir)
    repo = OSINTRepository(osint_db)

    # crt.sh deduplicated subdomain parsing
    crt = CrtShEngine(isolated_ctx.config, repo)
    ct_findings = crt.parse_ct_json(
        [
            {"id": 101, "common_name": "api.example.org", "name_value": "api.example.org\nwww.example.org"},
            {"id": 102, "common_name": "*.example.org", "name_value": "www.example.org"},
        ],
        "example.org",
    )
    titles = [f.finding_title for f in ct_findings]
    assert len(ct_findings) == 2
    assert any("api.example.org" in t for t in titles)
    assert any("www.example.org" in t for t in titles)

    # Create a real PNG image with Pillow and run ExifToolEngine (uses Pillow fallback cleanly)
    img_path = tmp_path / "evidence.png"
    Image.new("RGB", (64, 48), color=(0, 255, 136)).save(img_path, format="PNG")

    inv = repo.create_investigation(
        title="Image Test",
        category="image",
        target=str(img_path),
        selected_engines=["exiftool"],
    )
    exif_eng = ExifToolEngine(isolated_ctx.config, repo)
    res = exif_eng.execute(str(img_path), options={"investigation_id": inv["id"], "notes": "unit test"})
    assert res.status == "completed"
    assert len(res.findings) == 1
    assert "sha256" in res.findings[0].metadata["hashes"]
    assert len(repo.list_evidence(investigation_id=inv["id"])) == 1

    # Save findings and export HTML, JSON, CSV, TXT + Gephi/Maltego
    repo.replace_findings(inv["id"], res.findings)
    for fmt in ("html", "json", "csv", "txt"):
        rep = export_osint_report(
            repo,
            investigation_id=inv["id"],
            fmt=fmt,
            reports_dir=isolated_ctx.config.reports_dir,
        )
        assert Path(rep["file_path"]).is_file()

    gephi_res = GephiEngine(isolated_ctx.config, repo).execute(str(inv["id"]))
    assert Path(gephi_res.findings[0].evidence_reference).read_text(encoding="utf-8").startswith("<?xml")

    maltego_res = MaltegoEngine(isolated_ctx.config, repo).execute(str(inv["id"]))
    assert "Source,Relation,Target" in Path(maltego_res.findings[0].evidence_reference).read_text(
        encoding="utf-8"
    )

    graph = build_investigation_graph(inv["target"], "image", repo.get_findings(inv["id"]))
    assert len(graph["nodes"]) >= 3


def test_orchestrator_cancellation_and_encrypted_api_vault(isolated_ctx: AppContext) -> None:
    osint_db = OSINTDatabase(db_path=isolated_ctx.config.db_path, root_dir=isolated_ctx.config.root_dir)
    repo = OSINTRepository(osint_db)

    # Encrypted API key vault never exposes plaintext in list_api_settings()
    updated = repo.set_api_key("shodan", api_key="SUPER_SECRET_SHODAN_1234", rate_limit_rpm=25)
    assert updated["configured"] is True
    assert "SUPER_SECRET" not in json.dumps(updated)
    assert repo.resolve_api_key("shodan") == "SUPER_SECRET_SHODAN_1234"

    mgr = EngineManager(isolated_ctx.config, repo)
    orch = InvestigationOrchestrator(isolated_ctx.config, repo, mgr)
    inv = orch.create_and_validate(
        category="username",
        target="octocat",
        engine_ids=["sherlock", "maigret"],
    )

    ev = orch.get_cancel_event(inv["id"])
    ev.set()
    assert orch.cancel(inv["id"]) is True
    cur = repo.get_investigation(inv["id"])
    assert cur is not None and cur["status"] == "cancelled"
