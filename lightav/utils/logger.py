"""
LightAV Logger Module
Provides structured logging for scan results, system performance, and threat detection.
"""

import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any
import json


class AVLogger:
    """
    Centralized logging system for LightAV antivirus.
    Handles scan results, threat detection, and system performance logging.
    """
    
    def __init__(self, log_dir: str = "logs"):
        """
        Initialize the AVLogger.
        
        Args:
            log_dir: Directory to store log files
        """
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        # Setup different log files
        self.scan_log = self.log_dir / "scans.log"
        self.threat_log = self.log_dir / "threats.log"
        self.system_log = self.log_dir / "system.log"
        
        # Configure logging
        self._setup_loggers()
    
    def _setup_loggers(self) -> None:
        """Configure separate loggers for different purposes."""
        
        # Scan logger
        self.scan_logger = logging.getLogger("lightav.scan")
        self.scan_logger.setLevel(logging.INFO)
        scan_handler = logging.FileHandler(self.scan_log)
        scan_handler.setFormatter(
            logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        )
        self.scan_logger.addHandler(scan_handler)
        
        # Threat logger
        self.threat_logger = logging.getLogger("lightav.threat")
        self.threat_logger.setLevel(logging.WARNING)
        threat_handler = logging.FileHandler(self.threat_log)
        threat_handler.setFormatter(
            logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        )
        self.threat_logger.addHandler(threat_handler)
        
        # System logger
        self.system_logger = logging.getLogger("lightav.system")
        self.system_logger.setLevel(logging.INFO)
        system_handler = logging.FileHandler(self.system_log)
        system_handler.setFormatter(
            logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        )
        self.system_logger.addHandler(system_handler)
        
        # Console handler for all loggers
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(
            logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        )
        self.scan_logger.addHandler(console_handler)
        self.threat_logger.addHandler(console_handler)
        self.system_logger.addHandler(console_handler)
    
    def log_scan_start(self, scan_type: str, target_path: str) -> None:
        """
        Log the start of a scan operation.
        
        Args:
            scan_type: Type of scan (quick, full, custom)
            target_path: Path being scanned
        """
        self.scan_logger.info(f"Started {scan_type} scan on: {target_path}")
    
    def log_scan_complete(self, scan_type: str, files_scanned: int, 
                         threats_found: int, duration: float) -> None:
        """
        Log the completion of a scan operation.
        
        Args:
            scan_type: Type of scan
            files_scanned: Number of files scanned
            threats_found: Number of threats detected
            duration: Scan duration in seconds
        """
        self.scan_logger.info(
            f"Completed {scan_type} scan - Files: {files_scanned}, "
            f"Threats: {threats_found}, Duration: {duration:.2f}s"
        )
    
    def log_threat(self, file_path: str, threat_type: str, 
                   confidence: float, action_taken: str) -> None:
        """
        Log a detected threat.
        
        Args:
            file_path: Path to the malicious file
            threat_type: Type of threat detected
            confidence: Detection confidence (0-1)
            action_taken: Action taken (quarantined, deleted, etc.)
        """
        threat_data = {
            "timestamp": datetime.now().isoformat(),
            "file": file_path,
            "threat_type": threat_type,
            "confidence": confidence,
            "action": action_taken
        }
        self.threat_logger.warning(json.dumps(threat_data))
    
    def log_file_scan(self, file_path: str, is_malicious: bool, 
                     confidence: float, scan_time: float) -> None:
        """
        Log an individual file scan result.
        
        Args:
            file_path: Path to scanned file
            is_malicious: Whether file is malicious
            confidence: Detection confidence
            scan_time: Time taken to scan in seconds
        """
        status = "THREAT" if is_malicious else "CLEAN"
        self.scan_logger.info(
            f"[{status}] {file_path} - Confidence: {confidence:.2%}, "
            f"Time: {scan_time:.3f}s"
        )
    
    def log_system_stats(self, cpu_percent: float, memory_mb: float) -> None:
        """
        Log system resource usage.
        
        Args:
            cpu_percent: CPU usage percentage
            memory_mb: Memory usage in MB
        """
        self.system_logger.info(
            f"System Stats - CPU: {cpu_percent:.1f}%, Memory: {memory_mb:.1f}MB"
        )
    
    def log_monitor_event(self, event_type: str, file_path: str) -> None:
        """
        Log a file system monitor event.
        
        Args:
            event_type: Type of event (created, modified, deleted)
            file_path: Path to the affected file
        """
        self.system_logger.info(f"Monitor Event [{event_type}]: {file_path}")
    
    def log_error(self, component: str, error_msg: str) -> None:
        """
        Log an error.
        
        Args:
            component: Component where error occurred
            error_msg: Error message
        """
        self.system_logger.error(f"[{component}] {error_msg}")
    
    def get_recent_threats(self, limit: int = 50) -> list:
        """
        Retrieve recent threat detections.
        
        Args:
            limit: Maximum number of threats to retrieve
            
        Returns:
            List of threat records
        """
        threats = []
        if self.threat_log.exists():
            with open(self.threat_log, 'r') as f:
                lines = f.readlines()
                for line in lines[-limit:]:
                    try:
                        # Extract JSON from log line
                        json_start = line.find('{')
                        if json_start != -1:
                            threat_data = json.loads(line[json_start:])
                            threats.append(threat_data)
                    except json.JSONDecodeError:
                        continue
        return threats
    
    def clear_logs(self) -> None:
        """Clear all log files."""
        for log_file in [self.scan_log, self.threat_log, self.system_log]:
            if log_file.exists():
                log_file.unlink()
                log_file.touch()
