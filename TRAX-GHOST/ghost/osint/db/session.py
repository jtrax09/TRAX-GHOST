"""SQLAlchemy session factory & Alembic migration runner for OSINT persistence."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config as AlembicConfig
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from ghost.core.config import ConfigManager


class OSINTDatabase:
    """Manages SQLAlchemy engine, Alembic migrations, and scoped sessions on trax_ghost.db."""

    def __init__(self, db_path: Path | str | None = None, root_dir: Path | None = None) -> None:
        cfg_mgr = ConfigManager(root_dir=root_dir)
        self.root_dir = cfg_mgr.root_dir
        self.db_path = Path(db_path) if db_path else cfg_mgr.db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.url = f"sqlite:///{self.db_path}"
        self.engine = create_engine(
            self.url,
            connect_args={"check_same_thread": False},
            future=True,
        )

        @event.listens_for(self.engine, "connect")
        def _enable_fk(dbapi_conn, _conn_record):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        self.SessionLocal = sessionmaker(
            bind=self.engine, autoflush=False, autocommit=False, expire_on_commit=False
        )
        self.run_migrations()

    def run_migrations(self) -> None:
        alembic_dir = Path(__file__).resolve().parent / "alembic"
        package_root = alembic_dir.parents[3]
        alembic_ini = package_root / "alembic.ini"
        alembic_cfg = AlembicConfig(str(alembic_ini))
        alembic_cfg.set_main_option("script_location", str(alembic_dir))
        alembic_cfg.set_main_option("sqlalchemy.url", self.url)
        with self.engine.begin() as conn:
            alembic_cfg.attributes["connection"] = conn
            command.upgrade(alembic_cfg, "head")

    def session(self) -> Session:
        return self.SessionLocal()
