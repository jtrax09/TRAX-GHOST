"""Activity logging bridge writing to SQLite and standard logging."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghost.database.db import DatabaseManager


def get_logger(name: str = "trax_ghost") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.NullHandler()
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger


def record_event(
    db: DatabaseManager | None,
    level: str,
    module_id: str,
    message: str,
    details: str = "",
) -> None:
    if db is not None:
        try:
            db.log_activity(level, module_id, message, details)
        except Exception:
            pass
