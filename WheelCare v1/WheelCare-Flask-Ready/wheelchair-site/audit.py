"""Local, structured security audit logging for WheelCare."""
import json
import logging
from logging.handlers import RotatingFileHandler
from datetime import datetime, timezone
from pathlib import Path
import os
from flask import request, current_app
from flask_login import current_user

LOG_DIR = Path(__file__).resolve().parent / "logs"
LOG_DIR.mkdir(mode=0o700, exist_ok=True)
LOG_FILE = LOG_DIR / "audit.log"
fd = os.open(LOG_FILE, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
os.close(fd)
logger = logging.getLogger("wheelcare.audit")
logger.setLevel(logging.INFO)
logger.propagate = False
if not logger.handlers:
    handler = RotatingFileHandler(LOG_FILE, maxBytes=2_000_000, backupCount=5, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

def audit_event(event, outcome, *, anonymous=False, **details):
    try:
        actor = None if anonymous else current_user
        authenticated = actor is not None and actor.is_authenticated
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "outcome": outcome,
            "user_id": actor.get_id() if authenticated else None,
            "role": actor.role if authenticated else None,
            "source_ip": request.remote_addr,
            "endpoint": request.endpoint,
            **details,
        }
        logger.info(json.dumps(record, ensure_ascii=True))
    except Exception:
        current_app.logger.error("Audit event could not be recorded.")
