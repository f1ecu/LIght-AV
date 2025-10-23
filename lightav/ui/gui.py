"""
LightAV GUI
PyQt5-based graphical user interface for antivirus control and monitoring.
"""

import sys
import os
from pathlib import Path
from typing import Optional
from datetime import datetime

try:
    from PyQt5.QtWidgets import (
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
        QPushButton, QTableWidget, QTableWidgetItem, QTextEdit, QLabel,
        QProgressBar, QTabWidget, QHeaderView, QFileDialog, QGroupBox,
        QSplitter, QMessageBox
    )
    from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer
    from PyQt5.QtGui import QColor, QPalette
    PYQT5_AVAILABLE = True
except ImportError:
    PYQT5_AVAILABLE = False
    print("PyQt5 not available. Install with: pip install PyQt5")

import psutil
import threading


if PYQT5_AVAILABLE:
    
    class ScanThread(QThread):
        """Worker thread for scanning operations."""
        
        progress = pyqtSignal(float, dict)
        finished = pyqtSignal(dict)
        
        def __init__(self, scanner, scan_type: str, target_path: Optional[str] = None):
            super().__init__()
            self.scanner = scanner
            self.scan_type = scan_type
            self.target_path = target_path
        
        def run(self):
            """Execute the scan."""
            def progress_callback(progress_pct, result):
                self.progress.emit(progress_pct, result)
            
            if self.scan_type == "quick":
                summary = self.scanner.quick_scan(progress_callback)
            elif self.scan_type == "full":
                summary = self.scanner.full_scan(progress_callback)
            elif self.scan_type == "custom" and self.target_path:
                summary = self.scanner.scan_directory(
                    self.target_path, 
                    recursive=True,
                    progress_callback=progress_callback
                )
            else:
                summary = {}
            
            self.finished.emit(summary)


class LightAVGUI(QMainWindow):
    """
    Main GUI window for LightAV antivirus.
    """
    
    def __init__(self, scanner, monitor, logger, fingerprint):
        """
        Initialize the GUI.
        
        Args:
            scanner: FileScanner instance
            monitor: FileSystemMonitor instance
            logger: AVLogger instance
            fingerprint: FileFingerprint instance
        """
        super().__init__()
        
        self.scanner = scanner
        self.monitor = monitor
        self.logger = logger
        self.fingerprint = fingerprint
        
        self.scan_thread: Optional[ScanThread] = None
        self.dark_mode = False
        
        self.init_ui()
        
        # Start system monitoring timer
        self.system_timer = QTimer()
        self.system_timer.timeout.connect(self.update_system_stats)
        self.system_timer.start(2000)  # Update every 2 seconds
        
        # Start threat log refresh timer
        self.threat_timer = QTimer()
        self.threat_timer.timeout.connect(self.refresh_threat_log)
        self.threat_timer.start(5000)  # Update every 5 seconds
    
    def init_ui(self):
        """Initialize the user interface."""
        self.setWindowTitle("LightAV - AI-Driven Lightweight Antivirus")
        self.setGeometry(100, 100, 1200, 800)
        
        # Central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        # Main layout
        main_layout = QVBoxLayout(central_widget)
        
        # Header
        header_layout = self._create_header()
        main_layout.addLayout(header_layout)
        
        # Tab widget
        self.tabs = QTabWidget()
        self.tabs.addTab(self._create_scan_tab(), "Scanner")
        self.tabs.addTab(self._create_monitor_tab(), "Real-time Protection")
        self.tabs.addTab(self._create_threats_tab(), "Threat Log")
        self.tabs.addTab(self._create_stats_tab(), "Statistics")
        main_layout.addTab(self.tabs)
        
        # Status bar
        self.statusBar().showMessage("Ready")
        
        # Apply initial theme
        self.apply_theme()
    
    def _create_header(self) -> QHBoxLayout:
        """Create the header with title and controls."""
        header = QHBoxLayout()
        
        # Title
        title = QLabel("🛡️ LightAV Antivirus")
        title.setStyleSheet("font-size: 24px; font-weight: bold;")
        header.addWidget(title)
        
        header.addStretch()
        
        # Theme toggle
        self.theme_btn = QPushButton("🌙 Dark Mode")
        self.theme_btn.clicked.connect(self.toggle_theme)
        header.addWidget(self.theme_btn)
        
        return header
    
    def _create_scan_tab(self) -> QWidget:
        """Create the scanner tab."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        # Control buttons
        btn_layout = QHBoxLayout()
        
        self.quick_scan_btn = QPushButton("⚡ Quick Scan")
        self.quick_scan_btn.setStyleSheet("font-size: 14px; padding: 10px;")
        self.quick_scan_btn.clicked.connect(lambda: self.start_scan("quick"))
        btn_layout.addWidget(self.quick_scan_btn)
        
        self.full_scan_btn = QPushButton("🔍 Full Scan")
        self.full_scan_btn.setStyleSheet("font-size: 14px; padding: 10px;")
        self.full_scan_btn.clicked.connect(lambda: self.start_scan("full"))
        btn_layout.addWidget(self.full_scan_btn)
        
        self.custom_scan_btn = QPushButton("📁 Custom Scan")
        self.custom_scan_btn.setStyleSheet("font-size: 14px; padding: 10px;")
        self.custom_scan_btn.clicked.connect(self.custom_scan)
        btn_layout.addWidget(self.custom_scan_btn)
        
        self.stop_scan_btn = QPushButton("⏹️ Stop")
        self.stop_scan_btn.setStyleSheet("font-size: 14px; padding: 10px;")
        self.stop_scan_btn.clicked.connect(self.stop_scan)
        self.stop_scan_btn.setEnabled(False)
        btn_layout.addWidget(self.stop_scan_btn)
        
        layout.addLayout(btn_layout)
        
        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setTextVisible(True)
        layout.addWidget(self.progress_bar)
        
        # Scan status
        self.scan_status_label = QLabel("Status: Ready")
        layout.addWidget(self.scan_status_label)
        
        # Results table
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(4)
        self.results_table.setHorizontalHeaderLabels([
            "File Path", "Status", "Confidence", "Action"
        ])
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        layout.addWidget(self.results_table)
        
        return tab
    
    def _create_monitor_tab(self) -> QWidget:
        """Create the real-time protection tab."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        # Monitor controls
        control_group = QGroupBox("Real-time Protection")
        control_layout = QHBoxLayout(control_group)
        
        self.monitor_status_label = QLabel("Status: Stopped")
        control_layout.addWidget(self.monitor_status_label)
        
        control_layout.addStretch()
        
        self.start_monitor_btn = QPushButton("▶️ Start Monitoring")
        self.start_monitor_btn.clicked.connect(self.start_monitoring)
        control_layout.addWidget(self.start_monitor_btn)
        
        self.stop_monitor_btn = QPushButton("⏹️ Stop Monitoring")
        self.stop_monitor_btn.clicked.connect(self.stop_monitoring)
        self.stop_monitor_btn.setEnabled(False)
        control_layout.addWidget(self.stop_monitor_btn)
        
        layout.addWidget(control_group)
        
        # Monitored paths
        paths_group = QGroupBox("Monitored Paths")
        paths_layout = QVBoxLayout(paths_group)
        
        self.monitored_paths_text = QTextEdit()
        self.monitored_paths_text.setReadOnly(True)
        self.monitored_paths_text.setMaximumHeight(100)
        paths_layout.addWidget(self.monitored_paths_text)
        
        layout.addWidget(paths_group)
        
        # Recent detections
        detections_group = QGroupBox("Recent Detections")
        detections_layout = QVBoxLayout(detections_group)
        
        self.monitor_log = QTextEdit()
        self.monitor_log.setReadOnly(True)
        detections_layout.addWidget(self.monitor_log)
        
        layout.addWidget(detections_group)
        
        return tab
    
    def _create_threats_tab(self) -> QWidget:
        """Create the threat log tab."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        # Controls
        control_layout = QHBoxLayout()
        
        refresh_btn = QPushButton("🔄 Refresh")
        refresh_btn.clicked.connect(self.refresh_threat_log)
        control_layout.addWidget(refresh_btn)
        
        control_layout.addStretch()
        
        clear_btn = QPushButton("🗑️ Clear Log")
        clear_btn.clicked.connect(self.clear_threat_log)
        control_layout.addWidget(clear_btn)
        
        layout.addLayout(control_layout)
        
        # Threat table
        self.threat_table = QTableWidget()
        self.threat_table.setColumnCount(4)
        self.threat_table.setHorizontalHeaderLabels([
            "Timestamp", "File", "Confidence", "Action"
        ])
        self.threat_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        layout.addWidget(self.threat_table)
        
        return tab
    
    def _create_stats_tab(self) -> QWidget:
        """Create the statistics tab."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        # System stats
        system_group = QGroupBox("System Performance")
        system_layout = QVBoxLayout(system_group)
        
        self.cpu_label = QLabel("CPU Usage: 0%")
        system_layout.addWidget(self.cpu_label)
        
        self.cpu_progress = QProgressBar()
        system_layout.addWidget(self.cpu_progress)
        
        self.memory_label = QLabel("Memory Usage: 0 MB")
        system_layout.addWidget(self.memory_label)
        
        self.memory_progress = QProgressBar()
        system_layout.addWidget(self.memory_progress)
        
        layout.addWidget(system_group)
        
        # Scan stats
        scan_group = QGroupBox("Scan Statistics")
        scan_layout = QVBoxLayout(scan_group)
        
        self.scan_stats_label = QLabel("Loading statistics...")
        scan_layout.addWidget(self.scan_stats_label)
        
        layout.addWidget(scan_group)
        
        layout.addStretch()
        
        return tab
    
    def start_scan(self, scan_type: str):
        """
        Start a scan operation.
        
        Args:
            scan_type: Type of scan (quick, full, custom)
        """
        if self.scan_thread and self.scan_thread.isRunning():
            QMessageBox.warning(self, "Scan in Progress", 
                              "A scan is already running.")
            return
        
        # Clear previous results
        self.results_table.setRowCount(0)
        self.progress_bar.setValue(0)
        
        # Update UI
        self.quick_scan_btn.setEnabled(False)
        self.full_scan_btn.setEnabled(False)
        self.custom_scan_btn.setEnabled(False)
        self.stop_scan_btn.setEnabled(True)
        
        # Start scan thread
        self.scan_thread = ScanThread(self.scanner, scan_type)
        self.scan_thread.progress.connect(self.update_scan_progress)
        self.scan_thread.finished.connect(self.scan_finished)
        self.scan_thread.start()
        
        self.scan_status_label.setText(f"Status: Running {scan_type} scan...")
        self.statusBar().showMessage(f"Running {scan_type} scan...")
    
    def custom_scan(self):
        """Start a custom directory scan."""
        directory = QFileDialog.getExistingDirectory(
            self, "Select Directory to Scan"
        )
        
        if directory:
            if self.scan_thread and self.scan_thread.isRunning():
                QMessageBox.warning(self, "Scan in Progress",
                                  "A scan is already running.")
                return
            
            self.results_table.setRowCount(0)
            self.progress_bar.setValue(0)
            
            self.quick_scan_btn.setEnabled(False)
            self.full_scan_btn.setEnabled(False)
            self.custom_scan_btn.setEnabled(False)
            self.stop_scan_btn.setEnabled(True)
            
            self.scan_thread = ScanThread(self.scanner, "custom", directory)
            self.scan_thread.progress.connect(self.update_scan_progress)
            self.scan_thread.finished.connect(self.scan_finished)
            self.scan_thread.start()
            
            self.scan_status_label.setText(f"Status: Scanning {directory}...")
            self.statusBar().showMessage(f"Scanning {directory}...")
    
    def stop_scan(self):
        """Stop the current scan."""
        if self.scan_thread and self.scan_thread.isRunning():
            self.scanner.stop_scanning()
            self.scan_status_label.setText("Status: Stopping scan...")
            self.statusBar().showMessage("Stopping scan...")
    
    def update_scan_progress(self, progress: float, result: dict):
        """
        Update scan progress.
        
        Args:
            progress: Progress percentage
            result: Scan result for latest file
        """
        self.progress_bar.setValue(int(progress))
        
        # Add result to table
        if result.get('scanned', False):
            row = self.results_table.rowCount()
            self.results_table.insertRow(row)
            
            # File path
            self.results_table.setItem(row, 0, 
                QTableWidgetItem(result['path']))
            
            # Status
            status = "THREAT" if result.get('is_malicious', False) else "CLEAN"
            status_item = QTableWidgetItem(status)
            if status == "THREAT":
                status_item.setForeground(QColor(255, 0, 0))
            else:
                status_item.setForeground(QColor(0, 180, 0))
            self.results_table.setItem(row, 1, status_item)
            
            # Confidence
            confidence = result.get('confidence', 0.0)
            self.results_table.setItem(row, 2,
                QTableWidgetItem(f"{confidence:.1%}"))
            
            # Action
            action = result.get('action', 'none')
            self.results_table.setItem(row, 3,
                QTableWidgetItem(action))
            
            # Scroll to bottom
            self.results_table.scrollToBottom()
    
    def scan_finished(self, summary: dict):
        """
        Handle scan completion.
        
        Args:
            summary: Scan summary dictionary
        """
        # Update UI
        self.quick_scan_btn.setEnabled(True)
        self.full_scan_btn.setEnabled(True)
        self.custom_scan_btn.setEnabled(True)
        self.stop_scan_btn.setEnabled(False)
        
        self.progress_bar.setValue(100)
        
        # Update status
        files_scanned = summary.get('files_scanned', 0)
        threats_found = summary.get('threats_found', 0)
        duration = summary.get('duration', 0)
        
        status_msg = (f"Scan complete: {files_scanned} files scanned, "
                     f"{threats_found} threats found in {duration:.1f}s")
        self.scan_status_label.setText(f"Status: {status_msg}")
        self.statusBar().showMessage(status_msg)
        
        # Show message box
        QMessageBox.information(
            self,
            "Scan Complete",
            f"Scanned: {files_scanned} files\n"
            f"Threats: {threats_found}\n"
            f"Duration: {duration:.1f} seconds"
        )
        
        # Refresh threat log
        self.refresh_threat_log()
    
    def start_monitoring(self):
        """Start real-time file system monitoring."""
        def monitor_callback(result):
            """Callback for monitor detections."""
            if result.get('is_malicious', False):
                msg = (f"[{datetime.now().strftime('%H:%M:%S')}] THREAT: "
                      f"{result['path']} (Confidence: {result['confidence']:.1%})\n")
                self.monitor_log.append(msg)
        
        self.monitor.scan_callback = monitor_callback
        self.monitor.start_monitoring()
        
        # Update UI
        self.monitor_status_label.setText("Status: Active ✓")
        self.start_monitor_btn.setEnabled(False)
        self.stop_monitor_btn.setEnabled(True)
        
        # Show monitored paths
        paths = self.monitor.get_watched_paths()
        self.monitored_paths_text.setText("\n".join(paths))
        
        self.statusBar().showMessage("Real-time protection enabled")
    
    def stop_monitoring(self):
        """Stop real-time file system monitoring."""
        self.monitor.stop_monitoring()
        
        # Update UI
        self.monitor_status_label.setText("Status: Stopped")
        self.start_monitor_btn.setEnabled(True)
        self.stop_monitor_btn.setEnabled(False)
        
        self.statusBar().showMessage("Real-time protection disabled")
    
    def refresh_threat_log(self):
        """Refresh the threat log table."""
        threats = self.logger.get_recent_threats(100)
        
        self.threat_table.setRowCount(0)
        
        for threat in reversed(threats):  # Show newest first
            row = self.threat_table.rowCount()
            self.threat_table.insertRow(row)
            
            # Timestamp
            timestamp = threat.get('timestamp', '')
            if timestamp:
                dt = datetime.fromisoformat(timestamp)
                timestamp = dt.strftime('%Y-%m-%d %H:%M:%S')
            self.threat_table.setItem(row, 0, QTableWidgetItem(timestamp))
            
            # File
            file_path = threat.get('file', '')
            self.threat_table.setItem(row, 1, QTableWidgetItem(file_path))
            
            # Confidence
            confidence = threat.get('confidence', 0.0)
            self.threat_table.setItem(row, 2, 
                QTableWidgetItem(f"{confidence:.1%}"))
            
            # Action
            action = threat.get('action', '')
            self.threat_table.setItem(row, 3, QTableWidgetItem(action))
    
    def clear_threat_log(self):
        """Clear the threat log."""
        reply = QMessageBox.question(
            self,
            "Clear Threat Log",
            "Are you sure you want to clear all threat logs?",
            QMessageBox.Yes | QMessageBox.No
        )
        
        if reply == QMessageBox.Yes:
            self.logger.clear_logs()
            self.threat_table.setRowCount(0)
            self.statusBar().showMessage("Threat log cleared")
    
    def update_system_stats(self):
        """Update system resource statistics."""
        # Get system stats
        cpu_percent = psutil.cpu_percent(interval=0.1)
        memory = psutil.virtual_memory()
        memory_percent = memory.percent
        memory_mb = memory.used / 1024 / 1024
        
        # Update UI
        self.cpu_label.setText(f"CPU Usage: {cpu_percent:.1f}%")
        self.cpu_progress.setValue(int(cpu_percent))
        
        self.memory_label.setText(f"Memory Usage: {memory_mb:.0f} MB "
                                 f"({memory_percent:.1f}%)")
        self.memory_progress.setValue(int(memory_percent))
        
        # Update fingerprint stats
        stats = self.fingerprint.get_statistics()
        stats_text = (
            f"Total files scanned: {stats['total_files']}\n"
            f"Clean files: {stats['clean']}\n"
            f"Malicious files: {stats['malicious']}\n"
        )
        self.scan_stats_label.setText(stats_text)
    
    def toggle_theme(self):
        """Toggle between light and dark mode."""
        self.dark_mode = not self.dark_mode
        self.apply_theme()
    
    def apply_theme(self):
        """Apply the current theme."""
        if self.dark_mode:
            self.theme_btn.setText("☀️ Light Mode")
            self.setStyleSheet("""
                QMainWindow, QWidget {
                    background-color: #2b2b2b;
                    color: #ffffff;
                }
                QTableWidget {
                    background-color: #1e1e1e;
                    color: #ffffff;
                    gridline-color: #3c3c3c;
                }
                QHeaderView::section {
                    background-color: #3c3c3c;
                    color: #ffffff;
                    border: 1px solid #2b2b2b;
                }
                QPushButton {
                    background-color: #3c3c3c;
                    color: #ffffff;
                    border: 1px solid #555555;
                    padding: 5px;
                    border-radius: 3px;
                }
                QPushButton:hover {
                    background-color: #4c4c4c;
                }
                QTextEdit {
                    background-color: #1e1e1e;
                    color: #ffffff;
                }
                QGroupBox {
                    border: 1px solid #555555;
                    margin-top: 10px;
                }
                QGroupBox::title {
                    color: #ffffff;
                }
                QProgressBar {
                    border: 1px solid #555555;
                    background-color: #1e1e1e;
                    color: #ffffff;
                    text-align: center;
                }
                QProgressBar::chunk {
                    background-color: #0078d4;
                }
            """)
        else:
            self.theme_btn.setText("🌙 Dark Mode")
            self.setStyleSheet("")


def run_gui(scanner, monitor, logger, fingerprint):
    """
    Run the GUI application.
    
    Args:
        scanner: FileScanner instance
        monitor: FileSystemMonitor instance
        logger: AVLogger instance
        fingerprint: FileFingerprint instance
    """
    if not PYQT5_AVAILABLE:
        print("ERROR: PyQt5 is not available. Install it with: pip install PyQt5")
        return
    
    app = QApplication(sys.argv)
    window = LightAVGUI(scanner, monitor, logger, fingerprint)
    window.show()
    sys.exit(app.exec_())
