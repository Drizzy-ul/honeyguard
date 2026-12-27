import json
import logging
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from core.config import settings

# Configure standard console + file logger (guarded against duplicate handlers)
logger = logging.getLogger("HoneyGuard")
logger.setLevel(logging.INFO)
logger.propagate = False

if not logger.handlers:
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    log_file_path = Path(settings.JSON_LOG_PATH).parent / "honeypot.log"
    log_file_path.parent.mkdir(parents=True, exist_ok=True)
    file_handler = logging.FileHandler(log_file_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)


class JsonThreatLogger:
    """Thread-safe structured JSONL security event logger for SIEM ingestion."""

    def __init__(self, log_path: str = settings.JSON_LOG_PATH):
        self.log_path = log_path
        self._lock = threading.Lock()
        Path(self.log_path).parent.mkdir(parents=True, exist_ok=True)

    def log_event(self, event_data: dict):
        try:
            record = dict(event_data)
            if not record.get("timestamp"):
                record["timestamp"] = datetime.now(timezone.utc).isoformat()

            line = json.dumps(record, ensure_ascii=False)
            with self._lock:
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
        except Exception as e:
            logger.error(f"Failed to write JSON log: {e}")


threat_logger = JsonThreatLogger()
