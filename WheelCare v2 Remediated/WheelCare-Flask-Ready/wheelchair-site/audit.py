"""Local, structured security audit logging for WheelCare."""
import json
import logging
from logging.handlers import RotatingFileHandler
from datetime import datetime, timezone
from pathlib import Path
import os
import time
from flask import request, current_app, g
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

failed_counts = {}
MAX_FAILED_PER_MINUTE = 20
def init_audit(app):
    @app.after_request
    def write_audit_records(response):
        for record in g.pop("audit_records", []):
            record.setdefault("status", response.status_code)
            logger.info(json.dumps(record, ensure_ascii=True))
        return response
    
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
        if outcome != "success":
            key = (request.remote_addr, int(time.time() // 60))
            if len(failed_counts) > 1000:
                failed_counts.clear()
            failed_counts[key] = failed_counts.get(key, 0) + 1
            if failed_counts[key] == MAX_FAILED_PER_MINUTE + 1:
                record["event"] = "audit_throttled"
            elif failed_counts[key] > MAX_FAILED_PER_MINUTE + 1:
                return
        g.setdefault("audit_records", []).append(record)
    except Exception:
        current_app.logger.error("Audit event could not be recorded.")
