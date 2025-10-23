"""LightAV structured logging utilities.

Provides a JSON-formatted logger with console, file, and optional GUI handlers.
"""
from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime
from typing import Any, Callable, Dict, Optional

_DEFAULT_LOG_DIR = os.path.join(os.getcwd(), "logs")


class JSONFormatter(logging.Formatter):
    """Format logs as structured JSON lines."""

    def format(self, record: logging.LogRecord) -> str:  # type: ignore[override]
        payload: Dict[str, Any] = {
            "ts": datetime.utcfromtimestamp(record.created).isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        # Include extra fields if present
        for key, value in record.__dict__.items():
            if key not in {
                "name",
                "msg",
                "args",
                "levelname",
                "levelno",
                "pathname",
                "filename",
                "module",
                "exc_info",
                "exc_text",
                "stack_info",
                "lineno",
                "funcName",
                "created",
                "msecs",
                "relativeCreated",
                "thread",
                "threadName",
                "processName",
                "process",
            }:
                payload[key] = value
        return json.dumps(payload, ensure_ascii=False)


class GuiLogHandler(logging.Handler):
    """Logging handler that forwards records to a GUI callback.

    The callback receives a dict representing the structured log record.
    """

    def __init__(self, callback: Callable[[Dict[str, Any]], None], level: int = logging.INFO) -> None:
        super().__init__(level)
        self._callback = callback
        self._lock = threading.Lock()
        self._json_formatter = JSONFormatter()

    def emit(self, record: logging.LogRecord) -> None:  # type: ignore[override]
        try:
            with self._lock:
                if self._json_formatter:
                    formatted = self._json_formatter.format(record)
                    payload = json.loads(formatted)
                else:
                    payload = {"level": record.levelname, "msg": record.getMessage()}
                self._callback(payload)
        except Exception:
            # Never raise from logging
            self.handleError(record)


def ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def get_logger(
    name: str = "lightav",
    *,
    log_dir: Optional[str] = None,
    level: int = logging.INFO,
    gui_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> logging.Logger:
    """Create or return a configured logger.

    - Writes JSON logs to logs/lightav.log by default
    - Streams concise logs to console
    - Optionally forwards logs to a GUI via callback
    """
    logger = logging.getLogger(name)
    if getattr(logger, "_lightav_configured", False):
        # Update GUI handler if newly provided
        if gui_callback is not None:
            logger.addHandler(GuiLogHandler(gui_callback, level=level))
        return logger

    logger.setLevel(level)
    logger.propagate = False

    # Console handler
    ch = logging.StreamHandler()
    ch.setLevel(level)
    ch.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    logger.addHandler(ch)

    # File handler (JSON)
    log_dir = log_dir or _DEFAULT_LOG_DIR
    ensure_dir(log_dir)
    fh_path = os.path.join(log_dir, "lightav.log")
    fh = logging.FileHandler(fh_path, encoding="utf-8")
    fh.setLevel(level)
    fh.setFormatter(JSONFormatter())
    logger.addHandler(fh)

    # Optional GUI handler
    if gui_callback is not None:
        logger.addHandler(GuiLogHandler(gui_callback, level=level))

    # Mark configured
    setattr(logger, "_lightav_configured", True)

    logger.debug("Logger initialized", extra={"log_path": fh_path})
    return logger
