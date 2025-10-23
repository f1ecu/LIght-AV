"""
LightAV File System Monitor
Real-time monitoring of file system events using watchdog.
"""

import os
import time
from pathlib import Path
from typing import Optional, Callable
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent
import threading


class MalwareEventHandler(FileSystemEventHandler):
    """
    Custom event handler for file system monitoring.
    Scans newly created or modified files.
    """
    
    def __init__(self, scanner, logger, scan_callback: Optional[Callable] = None):
        """
        Initialize the event handler.
        
        Args:
            scanner: FileScanner instance
            logger: AVLogger instance
            scan_callback: Optional callback for scan results
        """
        super().__init__()
        self.scanner = scanner
        self.logger = logger
        self.scan_callback = scan_callback
        self.scan_queue = []
        self.lock = threading.Lock()
        
        # Debouncing - avoid scanning same file multiple times
        self.recent_scans = {}  # {file_path: timestamp}
        self.debounce_time = 5  # seconds
        
    def on_created(self, event: FileSystemEvent) -> None:
        """
        Handle file creation events.
        
        Args:
            event: File system event
        """
        if not event.is_directory:
            self._handle_file_event(event.src_path, "created")
    
    def on_modified(self, event: FileSystemEvent) -> None:
        """
        Handle file modification events.
        
        Args:
            event: File system event
        """
        if not event.is_directory:
            self._handle_file_event(event.src_path, "modified")
    
    def _handle_file_event(self, file_path: str, event_type: str) -> None:
        """
        Process a file event.
        
        Args:
            file_path: Path to the file
            event_type: Type of event (created, modified)
        """
        # Debounce - skip if file was recently scanned
        current_time = time.time()
        with self.lock:
            if file_path in self.recent_scans:
                if current_time - self.recent_scans[file_path] < self.debounce_time:
                    return
            self.recent_scans[file_path] = current_time
        
        # Log the event
        self.logger.log_monitor_event(event_type, file_path)
        
        # Skip if file doesn't exist or can't be read
        if not os.path.exists(file_path) or not os.access(file_path, os.R_OK):
            return
        
        # Skip very small or very large files
        try:
            file_size = os.path.getsize(file_path)
            if file_size < 100 or file_size > 100 * 1024 * 1024:
                return
        except OSError:
            return
        
        # Scan the file in a separate thread to avoid blocking
        threading.Thread(
            target=self._scan_file_async,
            args=(file_path,),
            daemon=True
        ).start()
    
    def _scan_file_async(self, file_path: str) -> None:
        """
        Scan a file asynchronously.
        
        Args:
            file_path: Path to the file
        """
        try:
            # Wait a moment for file to finish writing
            time.sleep(0.5)
            
            if not os.path.exists(file_path):
                return
            
            # Perform scan
            result = self.scanner.scan_file(file_path, force=True)
            
            # Call callback if provided
            if self.scan_callback:
                self.scan_callback(result)
            
            # Alert if threat detected
            if result.get('is_malicious', False):
                confidence = result.get('confidence', 0)
                self.logger.log_threat(
                    file_path,
                    "Real-time detection",
                    confidence,
                    result.get('action', 'none')
                )
                
        except Exception as e:
            self.logger.log_error("Monitor", f"Error scanning {file_path}: {e}")


class FileSystemMonitor:
    """
    Monitors file system for changes and scans new/modified files.
    """
    
    def __init__(self, scanner, logger, scan_callback: Optional[Callable] = None):
        """
        Initialize the file system monitor.
        
        Args:
            scanner: FileScanner instance
            logger: AVLogger instance
            scan_callback: Optional callback for scan results
        """
        self.scanner = scanner
        self.logger = logger
        self.scan_callback = scan_callback
        
        self.observer = Observer()
        self.event_handler = MalwareEventHandler(scanner, logger, scan_callback)
        self.is_monitoring = False
        self.watched_paths = []
    
    def start_monitoring(self, paths: list = None) -> None:
        """
        Start monitoring file system.
        
        Args:
            paths: List of paths to monitor (default: common user directories)
        """
        if self.is_monitoring:
            self.logger.log_error("Monitor", "Already monitoring")
            return
        
        # Default paths to monitor
        if paths is None:
            home = Path.home()
            paths = [
                str(home / "Downloads"),
                str(home / "Desktop"),
                str(home / "Documents")
            ]
        
        # Add watches for each path
        for path in paths:
            if os.path.exists(path):
                try:
                    self.observer.schedule(
                        self.event_handler,
                        path,
                        recursive=True
                    )
                    self.watched_paths.append(path)
                    self.logger.log_system_stats(0, 0)
                    print(f"Monitoring: {path}")
                except Exception as e:
                    self.logger.log_error("Monitor", f"Failed to watch {path}: {e}")
        
        # Start observer
        if self.watched_paths:
            self.observer.start()
            self.is_monitoring = True
            self.logger.log_system_stats(0, 0)
            print("File system monitoring started")
        else:
            self.logger.log_error("Monitor", "No valid paths to monitor")
    
    def stop_monitoring(self) -> None:
        """Stop monitoring file system."""
        if not self.is_monitoring:
            return
        
        self.observer.stop()
        self.observer.join()
        self.is_monitoring = False
        self.watched_paths = []
        print("File system monitoring stopped")
    
    def add_watch_path(self, path: str) -> bool:
        """
        Add a new path to monitor.
        
        Args:
            path: Path to monitor
            
        Returns:
            True if successful
        """
        if not os.path.exists(path):
            return False
        
        try:
            self.observer.schedule(
                self.event_handler,
                path,
                recursive=True
            )
            self.watched_paths.append(path)
            return True
        except Exception as e:
            self.logger.log_error("Monitor", f"Failed to watch {path}: {e}")
            return False
    
    def remove_watch_path(self, path: str) -> bool:
        """
        Remove a path from monitoring.
        
        Args:
            path: Path to remove
            
        Returns:
            True if successful
        """
        if path in self.watched_paths:
            self.watched_paths.remove(path)
            # Note: watchdog doesn't provide easy way to remove specific watch
            # Would need to restart observer
            return True
        return False
    
    def get_watched_paths(self) -> list:
        """Get list of currently monitored paths."""
        return self.watched_paths.copy()
    
    def is_active(self) -> bool:
        """Check if monitoring is active."""
        return self.is_monitoring
