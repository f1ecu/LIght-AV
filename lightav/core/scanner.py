"""
LightAV File Scanner
Implements file scanning with AI integration and system resource management.
"""

import os
import time
import psutil
from pathlib import Path
from typing import List, Dict, Callable, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading


class FileScanner:
    """
    Core file scanning engine with AI integration.
    Supports on-demand scans with adaptive resource management.
    """
    
    def __init__(self, predictor, fingerprint, logger, max_workers: int = 4):
        """
        Initialize the file scanner.
        
        Args:
            predictor: MalwarePredictor instance
            fingerprint: FileFingerprint instance
            logger: AVLogger instance
            max_workers: Maximum number of worker threads
        """
        self.predictor = predictor
        self.fingerprint = fingerprint
        self.logger = logger
        self.max_workers = max_workers
        
        self.is_scanning = False
        self.scan_paused = False
        self.stop_scan = False
        self.current_scan_stats = {
            'files_scanned': 0,
            'threats_found': 0,
            'files_skipped': 0,
            'current_file': ''
        }
        self.quarantine_dir = Path("lightav/quarantine")
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        
        # Adaptive scanning thresholds
        self.cpu_threshold = 80.0  # Pause scan if CPU > 80%
        self.memory_threshold = 85.0  # Pause scan if memory > 85%
    
    def scan_file(self, file_path: str, force: bool = False) -> Dict:
        """
        Scan a single file for malware.
        
        Args:
            file_path: Path to the file
            force: Force scan even if fingerprint exists
            
        Returns:
            Dictionary with scan results
        """
        start_time = time.time()
        result = {
            'path': file_path,
            'scanned': False,
            'is_malicious': False,
            'confidence': 0.0,
            'action': 'none',
            'error': None
        }
        
        try:
            # Check if file needs scanning
            if not force and not self.fingerprint.needs_scan(file_path):
                cached_result = self.fingerprint.get_scan_result(file_path)
                if cached_result:
                    result['scanned'] = True
                    result['is_malicious'] = cached_result.get('is_malicious', False)
                    result['confidence'] = cached_result.get('confidence', 0.0)
                    result['action'] = 'cached'
                    self.current_scan_stats['files_skipped'] += 1
                    return result
            
            # Skip files larger than 100MB (configurable)
            file_size = os.path.getsize(file_path)
            if file_size > 100 * 1024 * 1024:
                result['error'] = 'File too large'
                return result
            
            # Perform AI-based detection
            is_malicious, confidence = self.predictor.predict(file_path)
            
            # Compute file hash
            file_hash = self.fingerprint.compute_hash(file_path)
            
            # Update fingerprint database
            if file_hash:
                self.fingerprint.add_scan_result(
                    file_path, file_hash, is_malicious, confidence
                )
            
            result['scanned'] = True
            result['is_malicious'] = is_malicious
            result['confidence'] = confidence
            
            # Take action if malicious
            if is_malicious and confidence > 0.6:
                self._quarantine_file(file_path)
                result['action'] = 'quarantined'
                self.current_scan_stats['threats_found'] += 1
                
                # Log threat
                self.logger.log_threat(
                    file_path, 
                    "Malware detected",
                    confidence,
                    "quarantined"
                )
            
            self.current_scan_stats['files_scanned'] += 1
            
            # Log scan result
            scan_time = time.time() - start_time
            self.logger.log_file_scan(file_path, is_malicious, confidence, scan_time)
            
        except Exception as e:
            result['error'] = str(e)
            self.logger.log_error("Scanner", f"Error scanning {file_path}: {e}")
        
        return result
    
    def scan_directory(self, directory: str, recursive: bool = True,
                      progress_callback: Optional[Callable] = None) -> Dict:
        """
        Scan a directory for malware.
        
        Args:
            directory: Path to directory
            recursive: Scan subdirectories
            progress_callback: Optional callback for progress updates
            
        Returns:
            Dictionary with scan summary
        """
        self.is_scanning = True
        self.stop_scan = False
        start_time = time.time()
        
        # Reset stats
        self.current_scan_stats = {
            'files_scanned': 0,
            'threats_found': 0,
            'files_skipped': 0,
            'current_file': ''
        }
        
        # Log scan start
        self.logger.log_scan_start("directory", directory)
        
        # Collect files to scan
        files_to_scan = self._collect_files(directory, recursive)
        total_files = len(files_to_scan)
        
        results = []
        
        # Scan files with thread pool
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self.scan_file, file_path): file_path 
                for file_path in files_to_scan
            }
            
            for future in as_completed(futures):
                if self.stop_scan:
                    executor.shutdown(wait=False)
                    break
                
                # Adaptive scanning - pause if system load is high
                self._check_system_load()
                
                file_path = futures[future]
                self.current_scan_stats['current_file'] = file_path
                
                try:
                    result = future.result()
                    results.append(result)
                    
                    if progress_callback:
                        progress = (len(results) / total_files) * 100
                        progress_callback(progress, result)
                        
                except Exception as e:
                    self.logger.log_error("Scanner", f"Error in thread: {e}")
        
        # Calculate summary
        duration = time.time() - start_time
        summary = {
            'files_scanned': self.current_scan_stats['files_scanned'],
            'threats_found': self.current_scan_stats['threats_found'],
            'files_skipped': self.current_scan_stats['files_skipped'],
            'total_files': total_files,
            'duration': duration,
            'results': results
        }
        
        # Log scan completion
        self.logger.log_scan_complete(
            "directory",
            self.current_scan_stats['files_scanned'],
            self.current_scan_stats['threats_found'],
            duration
        )
        
        self.is_scanning = False
        return summary
    
    def quick_scan(self, progress_callback: Optional[Callable] = None) -> Dict:
        """
        Perform a quick scan of common locations.
        
        Args:
            progress_callback: Optional callback for progress updates
            
        Returns:
            Scan summary
        """
        # Scan common user directories
        scan_paths = []
        
        home = Path.home()
        common_paths = [
            home / "Downloads",
            home / "Desktop",
            home / "Documents",
            "/tmp"
        ]
        
        for path in common_paths:
            if path.exists():
                scan_paths.append(str(path))
        
        self.logger.log_scan_start("quick", ", ".join(scan_paths))
        
        all_results = []
        total_stats = {
            'files_scanned': 0,
            'threats_found': 0,
            'files_skipped': 0,
            'total_files': 0,
            'duration': 0
        }
        
        start_time = time.time()
        
        for path in scan_paths:
            if self.stop_scan:
                break
            summary = self.scan_directory(path, recursive=False, 
                                         progress_callback=progress_callback)
            all_results.extend(summary['results'])
            total_stats['files_scanned'] += summary['files_scanned']
            total_stats['threats_found'] += summary['threats_found']
            total_stats['files_skipped'] += summary['files_skipped']
            total_stats['total_files'] += summary['total_files']
        
        total_stats['duration'] = time.time() - start_time
        total_stats['results'] = all_results
        
        return total_stats
    
    def full_scan(self, progress_callback: Optional[Callable] = None) -> Dict:
        """
        Perform a full system scan.
        
        Args:
            progress_callback: Optional callback for progress updates
            
        Returns:
            Scan summary
        """
        home = str(Path.home())
        return self.scan_directory(home, recursive=True, 
                                  progress_callback=progress_callback)
    
    def _collect_files(self, directory: str, recursive: bool) -> List[str]:
        """
        Collect files to scan from a directory.
        
        Args:
            directory: Directory path
            recursive: Whether to recurse into subdirectories
            
        Returns:
            List of file paths
        """
        files = []
        dir_path = Path(directory)
        
        # Skip system and protected directories
        skip_dirs = {'proc', 'sys', 'dev', 'run', 'snap', '.git', 
                    'node_modules', '__pycache__', 'lightav'}
        
        try:
            if recursive:
                for root, dirs, filenames in os.walk(dir_path):
                    # Filter out skip directories
                    dirs[:] = [d for d in dirs if d not in skip_dirs]
                    
                    for filename in filenames:
                        file_path = os.path.join(root, filename)
                        if self._should_scan_file(file_path):
                            files.append(file_path)
            else:
                for item in dir_path.iterdir():
                    if item.is_file() and self._should_scan_file(str(item)):
                        files.append(str(item))
        except (PermissionError, OSError):
            pass
        
        return files
    
    def _should_scan_file(self, file_path: str) -> bool:
        """
        Determine if a file should be scanned.
        
        Args:
            file_path: Path to file
            
        Returns:
            True if file should be scanned
        """
        # Skip symbolic links
        if os.path.islink(file_path):
            return False
        
        # Skip files we can't read
        if not os.access(file_path, os.R_OK):
            return False
        
        # Skip very large files (>100MB)
        try:
            if os.path.getsize(file_path) > 100 * 1024 * 1024:
                return False
        except OSError:
            return False
        
        return True
    
    def _check_system_load(self) -> None:
        """
        Check system load and pause scanning if necessary.
        Implements adaptive scan scheduling.
        """
        cpu_percent = psutil.cpu_percent(interval=0.1)
        memory_percent = psutil.virtual_memory().percent
        
        if cpu_percent > self.cpu_threshold or memory_percent > self.memory_threshold:
            if not self.scan_paused:
                self.scan_paused = True
                self.logger.log_system_stats(cpu_percent, 
                                            psutil.Process().memory_info().rss / 1024 / 1024)
            time.sleep(1)  # Pause briefly
        else:
            self.scan_paused = False
    
    def _quarantine_file(self, file_path: str) -> None:
        """
        Move a malicious file to quarantine.
        
        Args:
            file_path: Path to the malicious file
        """
        try:
            import shutil
            file_name = Path(file_path).name
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            quarantine_path = self.quarantine_dir / f"{timestamp}_{file_name}"
            
            shutil.move(file_path, quarantine_path)
            self.logger.log_system_stats(
                psutil.cpu_percent(),
                psutil.Process().memory_info().rss / 1024 / 1024
            )
        except Exception as e:
            self.logger.log_error("Quarantine", f"Failed to quarantine {file_path}: {e}")
    
    def stop_scanning(self) -> None:
        """Stop the current scan operation."""
        self.stop_scan = True
    
    def get_scan_stats(self) -> Dict:
        """Get current scan statistics."""
        return self.current_scan_stats.copy()
