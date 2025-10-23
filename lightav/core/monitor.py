"""Filesystem monitor for LightAV using watchdog."""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional

from watchdog.events import FileSystemEventHandler, FileSystemEvent
from watchdog.observers import Observer

from ..utils.logger import get_logger


@dataclass
class MonitorEvent:
    path: str
    event_type: str  # created, modified, moved, deleted


class _Handler(FileSystemEventHandler):
    def __init__(self, on_event: Callable[[MonitorEvent], None], logger_name: str = "lightav.monitor") -> None:
        super().__init__()
        self._on_event = on_event
        self._logger = get_logger(logger_name)

    def on_created(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        if event.is_directory:
            return
        self._emit(event, "created")

    def on_modified(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        if event.is_directory:
            return
        self._emit(event, "modified")

    def on_moved(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        if event.is_directory:
            return
        self._emit(event, "moved")

    def on_deleted(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        if event.is_directory:
            return
        self._emit(event, "deleted")

    def _emit(self, event: FileSystemEvent, event_type: str) -> None:
        try:
            path = getattr(event, "dest_path", None) or event.src_path
        except Exception:
            path = event.src_path
        self._on_event(MonitorEvent(path=path, event_type=event_type))
        self._logger.debug("fs event", extra={"path": path, "type": event_type})


class Monitor:
    """Wrapper around watchdog Observer to monitor directories and forward events."""

    def __init__(self, on_event: Callable[[MonitorEvent], None]) -> None:
        self._on_event = on_event
        self._observer = Observer()
        self._handler = _Handler(on_event)
        self._lock = threading.Lock()
        self._started = False

    def start(self, root_dirs: Iterable[str]) -> None:
        with self._lock:
            if self._started:
                return
            for root in root_dirs:
                if os.path.isdir(root):
                    self._observer.schedule(self._handler, root, recursive=True)
            self._observer.start()
            self._started = True

    def stop(self) -> None:
        with self._lock:
            if not self._started:
                return
            self._observer.stop()
            self._observer.join(timeout=2)
            self._started = False
