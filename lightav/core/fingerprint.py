"""
LightAV File Fingerprinting Module
Uses SHA256 hashing to track scanned files and avoid redundant scans.
"""

import hashlib
import json
from pathlib import Path
from typing import Optional, Dict, Set
from datetime import datetime
import os


class FileFingerprint:
    """
    Manages file fingerprints using SHA256 hashing.
    Prevents redundant scans by tracking file hashes and modification times.
    """
    
    def __init__(self, database_path: str = "lightav/fingerprint_db.json"):
        """
        Initialize the fingerprinting system.
        
        Args:
            database_path: Path to store fingerprint database
        """
        self.database_path = Path(database_path)
        self.fingerprints: Dict[str, Dict] = {}
        self._load_database()
    
    def _load_database(self) -> None:
        """Load fingerprint database from disk."""
        if self.database_path.exists():
            try:
                with open(self.database_path, 'r') as f:
                    self.fingerprints = json.load(f)
            except (json.JSONDecodeError, IOError):
                self.fingerprints = {}
    
    def _save_database(self) -> None:
        """Save fingerprint database to disk."""
        try:
            self.database_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.database_path, 'w') as f:
                json.dump(self.fingerprints, f, indent=2)
        except IOError as e:
            print(f"Error saving fingerprint database: {e}")
    
    @staticmethod
    def compute_hash(file_path: str, chunk_size: int = 8192) -> Optional[str]:
        """
        Compute SHA256 hash of a file.
        
        Args:
            file_path: Path to the file
            chunk_size: Size of chunks to read (for memory efficiency)
            
        Returns:
            SHA256 hash as hex string, or None if error
        """
        try:
            sha256_hash = hashlib.sha256()
            with open(file_path, 'rb') as f:
                while chunk := f.read(chunk_size):
                    sha256_hash.update(chunk)
            return sha256_hash.hexdigest()
        except (IOError, OSError) as e:
            return None
    
    def get_file_info(self, file_path: str) -> Dict:
        """
        Get file metadata.
        
        Args:
            file_path: Path to the file
            
        Returns:
            Dictionary with file info
        """
        try:
            stat = os.stat(file_path)
            return {
                'size': stat.st_size,
                'mtime': stat.st_mtime,
                'path': str(Path(file_path).absolute())
            }
        except (IOError, OSError):
            return {}
    
    def needs_scan(self, file_path: str) -> bool:
        """
        Check if a file needs to be scanned.
        
        Args:
            file_path: Path to the file
            
        Returns:
            True if file needs scanning, False otherwise
        """
        file_info = self.get_file_info(file_path)
        if not file_info:
            return False  # Can't access file
        
        abs_path = file_info['path']
        
        # File not in database - needs scan
        if abs_path not in self.fingerprints:
            return True
        
        # Check if file was modified since last scan
        last_scan = self.fingerprints[abs_path]
        if file_info['mtime'] > last_scan.get('mtime', 0):
            return True
        
        # Check if file size changed
        if file_info['size'] != last_scan.get('size', 0):
            return True
        
        return False
    
    def add_scan_result(self, file_path: str, file_hash: str, 
                       is_malicious: bool, confidence: float) -> None:
        """
        Record a file scan result.
        
        Args:
            file_path: Path to the scanned file
            file_hash: SHA256 hash of the file
            is_malicious: Whether file is malicious
            confidence: Detection confidence (0-1)
        """
        file_info = self.get_file_info(file_path)
        if not file_info:
            return
        
        abs_path = file_info['path']
        self.fingerprints[abs_path] = {
            'hash': file_hash,
            'size': file_info['size'],
            'mtime': file_info['mtime'],
            'scan_time': datetime.now().isoformat(),
            'is_malicious': is_malicious,
            'confidence': confidence
        }
        self._save_database()
    
    def get_scan_result(self, file_path: str) -> Optional[Dict]:
        """
        Get previous scan result for a file.
        
        Args:
            file_path: Path to the file
            
        Returns:
            Scan result dictionary or None
        """
        file_info = self.get_file_info(file_path)
        if not file_info:
            return None
        
        abs_path = file_info['path']
        return self.fingerprints.get(abs_path)
    
    def remove_fingerprint(self, file_path: str) -> None:
        """
        Remove a fingerprint from the database.
        
        Args:
            file_path: Path to the file
        """
        abs_path = str(Path(file_path).absolute())
        if abs_path in self.fingerprints:
            del self.fingerprints[abs_path]
            self._save_database()
    
    def get_statistics(self) -> Dict:
        """
        Get fingerprint database statistics.
        
        Returns:
            Dictionary with statistics
        """
        total = len(self.fingerprints)
        malicious = sum(1 for fp in self.fingerprints.values() 
                       if fp.get('is_malicious', False))
        clean = total - malicious
        
        return {
            'total_files': total,
            'malicious': malicious,
            'clean': clean
        }
    
    def clear_database(self) -> None:
        """Clear all fingerprints."""
        self.fingerprints = {}
        self._save_database()
