"""PyQt5 GUI for LightAV with Tkinter fallback.

Provides Quick Scan and Full Scan, live results, threat log view, and system stats.
"""
from __future__ import annotations

import os
import queue
import threading
import time
from dataclasses import dataclass
from typing import Callable, List, Optional

import psutil

# Try PyQt5 first
try:
    from PyQt5 import QtCore, QtGui, QtWidgets  # type: ignore
except Exception:  # pragma: no cover - optional
    QtCore = None  # type: ignore
    QtGui = None  # type: ignore
    QtWidgets = None  # type: ignore

from ..core.scanner import ScanResult, Scanner
from ..core.fingerprint import FingerprintStore
from ..core.monitor import Monitor, MonitorEvent
from ..ai.model_loader import load_model
from ..ai.predictor import Predictor
from ..utils.logger import get_logger


@dataclass
class UiCallbacks:
    on_quick_scan: Callable[[], None]
    on_full_scan: Callable[[], None]


class _StatsThread(threading.Thread):
    def __init__(self, update: Callable[[float, float], None]) -> None:
        super().__init__(daemon=True)
        self._update = update
        self._stop = threading.Event()

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                cpu = psutil.cpu_percent(interval=0.5)
                mem = psutil.virtual_memory().percent
                self._update(cpu, mem)
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()


# ----------------------------- PyQt5 UI -------------------------------------
if QtWidgets is not None:

    class LightAVWindow(QtWidgets.QMainWindow):  # type: ignore[misc]
        def __init__(self, root_dirs: Optional[List[str]] = None) -> None:
            super().__init__()
            self.setWindowTitle("LightAV – AI-Driven Lightweight Antivirus")
            self.resize(980, 640)

            self._result_queue: "queue.Queue[ScanResult]" = queue.Queue()

            # Logger integrates via GUI callback later
            self._logger = get_logger("lightav.gui")

            # Initialize AI
            model, backend = load_model()
            self._predictor = Predictor(model, backend)

            # Core services
            self._fp = FingerprintStore()
            self._scanner = Scanner(
                predictor=self._predictor,
                fingerprint_store=self._fp,
                gui_callback=self._result_queue.put,
            )
            self._monitor = Monitor(self._handle_monitor_event)

            self._root_dirs = root_dirs or [os.getcwd()]

            central = QtWidgets.QWidget(self)
            self.setCentralWidget(central)

            # Theme
            self._is_dark = True
            self._apply_theme()

            # Layouts
            layout = QtWidgets.QVBoxLayout(central)

            # Controls row
            controls = QtWidgets.QHBoxLayout()
            self.quick_btn = QtWidgets.QPushButton("Quick Scan")
            self.full_btn = QtWidgets.QPushButton("Full Scan")
            self.theme_btn = QtWidgets.QPushButton("Toggle Theme")
            controls.addWidget(self.quick_btn)
            controls.addWidget(self.full_btn)
            controls.addStretch(1)
            controls.addWidget(self.theme_btn)

            # Stats row
            stats = QtWidgets.QHBoxLayout()
            self.cpu_label = QtWidgets.QLabel("CPU: 0%")
            self.mem_label = QtWidgets.QLabel("Memory: 0%")
            stats.addWidget(self.cpu_label)
            stats.addWidget(self.mem_label)
            stats.addStretch(1)

            # Results table
            self.table = QtWidgets.QTableWidget(0, 5)
            self.table.setHorizontalHeaderLabels(["Path", "Malicious", "Probability", "Reason", "Backend"]) 
            self.table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)

            # Log view
            self.log_view = QtWidgets.QTextEdit()
            self.log_view.setReadOnly(True)
            self.log_view.setMinimumHeight(120)

            layout.addLayout(controls)
            layout.addLayout(stats)
            layout.addWidget(self.table)
            layout.addWidget(self.log_view)

            # Wire events
            self.quick_btn.clicked.connect(self._on_quick_scan)
            self.full_btn.clicked.connect(self._on_full_scan)
            self.theme_btn.clicked.connect(self._toggle_theme)

            # Background result pump
            self._pump_timer = QtCore.QTimer(self)
            self._pump_timer.timeout.connect(self._drain_results)
            self._pump_timer.start(200)

            # System stats thread
            self._stats_thread = _StatsThread(self._update_stats)
            self._stats_thread.start()

            self._logger.info("GUI initialized", extra={"backend": backend})
            # Start monitoring
            try:
                self._monitor.start(self._root_dirs)
                self.log_view.append("Real-time monitor started.")
            except Exception:
                pass

        # --- theme ---
        def _apply_theme(self) -> None:
            if self._is_dark:
                self.setStyleSheet(
                    """
                    QWidget { background-color: #121212; color: #e0e0e0; }
                    QPushButton { background-color: #1e1e1e; border: 1px solid #333; padding: 6px; }
                    QTableWidget { background-color: #1a1a1a; }
                    QTextEdit { background-color: #1a1a1a; }
                    """
                )
            else:
                self.setStyleSheet("")

        def _toggle_theme(self) -> None:
            self._is_dark = not self._is_dark
            self._apply_theme()

        # --- actions ---
        def _on_quick_scan(self) -> None:
            self.log_view.append("Starting quick scan...")
            self._scanner.quick_scan(self._root_dirs)

        def _on_full_scan(self) -> None:
            self.log_view.append("Starting full scan...")
            self._scanner.full_scan(self._root_dirs)

        def _update_stats(self, cpu: float, mem: float) -> None:
            # called from background thread; use signals via single-shot timer
            def update_labels() -> None:
                self.cpu_label.setText(f"CPU: {cpu:.0f}%")
                self.mem_label.setText(f"Memory: {mem:.0f}%")
            QtCore.QTimer.singleShot(0, update_labels)

        def _drain_results(self) -> None:
            drained = 0
            while True:
                try:
                    res = self._result_queue.get_nowait()
                except queue.Empty:
                    break
                self._append_result(res)
                drained += 1
            if drained:
                self.log_view.append(f"Processed {drained} scan result(s)")

        def _append_result(self, res: ScanResult) -> None:
            row = self.table.rowCount()
            self.table.insertRow(row)
            items = [
                QtWidgets.QTableWidgetItem(res.path),
                QtWidgets.QTableWidgetItem("YES" if res.malicious else "No"),
                QtWidgets.QTableWidgetItem(f"{res.probability:.2f}"),
                QtWidgets.QTableWidgetItem(res.reason),
                QtWidgets.QTableWidgetItem(res.backend),
            ]
            for col, it in enumerate(items):
                if res.malicious and col == 1:
                    it.setBackground(QtGui.QColor("#8b0000"))
                    it.setForeground(QtGui.QColor("#ffffff"))
                self.table.setItem(row, col, it)
            # Append to log view for visibility
            if res.malicious:
                self.log_view.append(f"THREAT: {res.path} (p={res.probability:.2f})")
            else:
                self.log_view.append(f"OK: {res.path} (p={res.probability:.2f})")

        def _handle_monitor_event(self, ev: MonitorEvent) -> None:
            if ev.event_type in {"created", "modified", "moved"} and os.path.isfile(ev.path):
                self._scanner.queue_scan([ev.path])
                # UI thread append via single-shot
                def append_line() -> None:
                    self.log_view.append(f"Event {ev.event_type}: queued {ev.path}")
                QtCore.QTimer.singleShot(0, append_line)

        def closeEvent(self, event: "QtGui.QCloseEvent") -> None:  # type: ignore[override]
            try:
                self._stats_thread.stop()
            except Exception:
                pass
            try:
                self._monitor.stop()
            except Exception:
                pass
            event.accept()


# ----------------------------- Tkinter fallback ------------------------------
if QtWidgets is None:
    import tkinter as tk  # type: ignore
    from tkinter import ttk, messagebox  # type: ignore

    class LightAVWindow(tk.Tk):  # type: ignore[misc]
        def __init__(self, root_dirs: Optional[List[str]] = None) -> None:
            super().__init__()
            self.title("LightAV – AI-Driven Lightweight Antivirus")
            self.geometry("960x620")

            self._result_queue: "queue.Queue[ScanResult]" = queue.Queue()

            # Logger
            self._logger = get_logger("lightav.gui")

            # AI
            model, backend = load_model()
            self._predictor = Predictor(model, backend)

            # Core
            self._fp = FingerprintStore()
            self._scanner = Scanner(
                predictor=self._predictor,
                fingerprint_store=self._fp,
                gui_callback=self._result_queue.put,
            )
            self._monitor = Monitor(self._handle_monitor_event)

            self._root_dirs = root_dirs or [os.getcwd()]

            # Controls
            top = ttk.Frame(self)
            top.pack(fill=tk.X, padx=8, pady=8)
            self.quick_btn = ttk.Button(top, text="Quick Scan", command=self._on_quick_scan)
            self.full_btn = ttk.Button(top, text="Full Scan", command=self._on_full_scan)
            self.quick_btn.pack(side=tk.LEFT)
            self.full_btn.pack(side=tk.LEFT, padx=(8, 0))

            # Stats
            stats = ttk.Frame(self)
            stats.pack(fill=tk.X, padx=8)
            self.cpu_label = ttk.Label(stats, text="CPU: 0%")
            self.mem_label = ttk.Label(stats, text="Memory: 0%")
            self.cpu_label.pack(side=tk.LEFT)
            self.mem_label.pack(side=tk.LEFT, padx=(8, 0))

            # Table
            self.tree = ttk.Treeview(self, columns=("Path", "Malicious", "Probability", "Reason", "Backend"), show="headings")
            for col in ("Path", "Malicious", "Probability", "Reason", "Backend"):
                self.tree.heading(col, text=col)
                self.tree.column(col, width=150 if col != "Path" else 420)
            self.tree.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

            # Log
            self.log_text = tk.Text(self, height=8)
            self.log_text.pack(fill=tk.BOTH, expand=False, padx=8, pady=(0, 8))

            # Timers/threads
            self.after(200, self._drain_results)
            self._stats_thread = _StatsThread(self._update_stats)
            self._stats_thread.start()

            self._logger.info("GUI initialized", extra={"backend": backend})
            # Start monitoring
            try:
                self._monitor.start(self._root_dirs)
                self.log_text.insert(tk.END, "Real-time monitor started.\n")
            except Exception:
                pass

        def _on_quick_scan(self) -> None:
            self.log_text.insert(tk.END, "Starting quick scan...\n")
            self._scanner.quick_scan(self._root_dirs)

        def _on_full_scan(self) -> None:
            self.log_text.insert(tk.END, "Starting full scan...\n")
            self._scanner.full_scan(self._root_dirs)

        def _update_stats(self, cpu: float, mem: float) -> None:
            def update_labels() -> None:
                self.cpu_label.config(text=f"CPU: {cpu:.0f}%")
                self.mem_label.config(text=f"Memory: {mem:.0f}%")
            self.after(0, update_labels)

        def _drain_results(self) -> None:
            drained = 0
            while True:
                try:
                    res = self._result_queue.get_nowait()
                except queue.Empty:
                    break
                self._append_result(res)
                drained += 1
            if drained:
                self.log_text.insert(tk.END, f"Processed {drained} scan result(s)\n")
            self.after(250, self._drain_results)

        def _append_result(self, res: ScanResult) -> None:
            self.tree.insert("", tk.END, values=(res.path, "YES" if res.malicious else "No", f"{res.probability:.2f}", res.reason, res.backend))
            if res.malicious:
                self.log_text.insert(tk.END, f"THREAT: {res.path} (p={res.probability:.2f})\n")
            else:
                self.log_text.insert(tk.END, f"OK: {res.path} (p={res.probability:.2f})\n")

        def _handle_monitor_event(self, ev: MonitorEvent) -> None:
            if ev.event_type in {"created", "modified", "moved"} and os.path.isfile(ev.path):
                self._scanner.queue_scan([ev.path])
                self.after(0, lambda: self.log_text.insert(tk.END, f"Event {ev.event_type}: queued {ev.path}\n"))

        def destroy(self) -> None:  # type: ignore[override]
            try:
                self._stats_thread.stop()
            except Exception:
                pass
            try:
                self._monitor.stop()
            except Exception:
                pass
            super().destroy()
