"""Scanner module for LightAV.

Provides on-demand and background scanning with adaptive scheduling and quarantine.
"""
from __future__ import annotations

import concurrent.futures
import os
import queue
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, List, Optional

import psutil

from ..ai.predictor import ModelPrediction, Predictor
from ..utils.logger import get_logger
from .fingerprint import FingerprintStore


@dataclass
class ScanResult:
    path: str
    malicious: bool
    probability: float
    reason: str
    backend: str
    sha256: Optional[str]


class Scanner:
    """File scanner integrating Predictor and FingerprintStore.

    - Supports quick and full scan modes
    - Adaptive throttling under high system load
    - Quarantine for detected threats
    - Threaded worker pool for responsiveness
    """

    def __init__(
        self,
        predictor: Predictor,
        fingerprint_store: FingerprintStore,
        quarantine_dir: str = os.path.join(os.getcwd(), "quarantine"),
        probability_threshold: float = 0.80,
        max_workers: int = max(2, os.cpu_count() or 2),
        gui_callback: Optional[Callable[[ScanResult], None]] = None,
    ) -> None:
        self._predictor = predictor
        self._fp = fingerprint_store
        self._threshold = probability_threshold
        self._quarantine_dir = quarantine_dir
        os.makedirs(self._quarantine_dir, exist_ok=True)
        self._logger = get_logger(gui_callback=None)  # core logger; GUI can attach its own handler
        self._gui_callback = gui_callback
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
        self._stop_event = threading.Event()
        self._task_queue: "queue.Queue[str]" = queue.Queue()

        self._bg_thread = threading.Thread(target=self._worker_loop, daemon=True, name="ScannerWorker")
        self._bg_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._executor.shutdown(wait=False, cancel_futures=True)

    # --------------------------- public API ---------------------------------
    def queue_scan(self, file_paths: Iterable[str]) -> None:
        for p in file_paths:
            self._task_queue.put(p)

    def quick_scan(self, root_dirs: List[str]) -> None:
        for root in root_dirs:
            for p in self._iter_files(root, max_size_bytes=50 * 1024 * 1024):  # skip huge files in quick scan
                self._task_queue.put(p)

    def full_scan(self, root_dirs: List[str]) -> None:
        for root in root_dirs:
            for p in self._iter_files(root, max_size_bytes=None):
                self._task_queue.put(p)

    # --------------------------- internal -----------------------------------
    def _iter_files(self, root: str, max_size_bytes: Optional[int]) -> Iterable[str]:
        for dirpath, dirnames, filenames in os.walk(root):
            # Skip common heavy directories
            skip_dirs = {"node_modules", "venv", ".git", "__pycache__"}
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            for name in filenames:
                p = os.path.join(dirpath, name)
                try:
                    st = os.stat(p)
                except Exception:
                    continue
                if max_size_bytes is not None and st.st_size > max_size_bytes:
                    continue
                yield p

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                file_path = self._task_queue.get(timeout=0.25)
            except queue.Empty:
                continue

            # Adaptive throttling
            while self._should_throttle():
                time.sleep(0.5)
                if self._stop_event.is_set():
                    return

            # Dispatch
            self._executor.submit(self._scan_one_safely, file_path)

    def _should_throttle(self) -> bool:
        try:
            cpu = psutil.cpu_percent(interval=0.05)
            mem = psutil.virtual_memory().percent
            return cpu > 85.0 or mem > 90.0
        except Exception:
            return False

    def _scan_one_safely(self, file_path: str) -> None:
        try:
            result = self._scan_one(file_path)
            if result is not None:
                self._emit_result(result)
        except Exception as e:
            self._logger.exception("Scan failed", extra={"path": file_path, "error": str(e)})

    def _scan_one(self, file_path: str) -> Optional[ScanResult]:
        if not os.path.isfile(file_path):
            return None

        needs_scan, entry = self._fp.needs_scan(file_path)
        if not needs_scan:
            return None

        # Compute fingerprint before prediction to capture latest state
        entry = self._fp.update_for_file(file_path)
        sha256 = entry.sha256 if entry else None

        prediction: ModelPrediction = self._predictor.predict_file(file_path)
        malicious = prediction.probability >= self._threshold
        reason = f"prob>={self._threshold:.2f}" if malicious else "prob<threshold"

        if malicious:
            self._quarantine_file(file_path, sha256)
            self._logger.warning(
                "Threat detected",
                extra={
                    "path": file_path,
                    "sha256": sha256,
                    "prob": prediction.probability,
                    "backend": prediction.backend,
                },
            )
        else:
            self._logger.info(
                "File scanned",
                extra={
                    "path": file_path,
                    "sha256": sha256,
                    "prob": prediction.probability,
                    "backend": prediction.backend,
                },
            )

        return ScanResult(
            path=file_path,
            malicious=malicious,
            probability=prediction.probability,
            reason=reason,
            backend=prediction.backend,
            sha256=sha256,
        )

    def _emit_result(self, result: ScanResult) -> None:
        if self._gui_callback is not None:
            try:
                self._gui_callback(result)
            except Exception:
                pass

    def _quarantine_file(self, file_path: str, sha256: Optional[str]) -> None:
        try:
            name = Path(file_path).name
            suffix = f"_{sha256[:8]}" if sha256 else ""
            dest = os.path.join(self._quarantine_dir, f"{name}{suffix}.quarantine")
            # If file already exists in quarantine, add numeric suffix
            base, ext = os.path.splitext(dest)
            i = 1
            candidate = dest
            while os.path.exists(candidate):
                candidate = f"{base}_{i}{ext}"
                i += 1
            shutil.move(file_path, candidate)
        except Exception as e:
            self._logger.exception("Failed to quarantine", extra={"path": file_path, "error": str(e)})
