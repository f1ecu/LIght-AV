#!/usr/bin/env python3
"""
LightAV - AI-Driven Lightweight Antivirus
Main entry point for the application.
"""

import sys
import os
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from lightav.utils.logger import AVLogger
from lightav.core.fingerprint import FileFingerprint
from lightav.ai.model_loader import ModelLoader
from lightav.ai.predictor import MalwarePredictor
from lightav.core.scanner import FileScanner
from lightav.core.monitor import FileSystemMonitor
from lightav.ui.gui import run_gui


def initialize_components():
    """
    Initialize all LightAV components.
    
    Returns:
        Tuple of (scanner, monitor, logger, fingerprint)
    """
    print("=" * 60)
    print("LightAV - AI-Driven Lightweight Antivirus")
    print("=" * 60)
    print()
    
    # Initialize logger
    print("[1/6] Initializing logger...")
    logger = AVLogger(log_dir="lightav/logs")
    
    # Initialize fingerprint database
    print("[2/6] Loading fingerprint database...")
    fingerprint = FileFingerprint(database_path="lightav/fingerprint_db.json")
    
    # Initialize AI model
    print("[3/6] Loading AI model...")
    model_loader = ModelLoader(model_dir="lightav/models")
    
    # Try to auto-load a model
    if not model_loader.auto_load_model():
        print("    No pretrained model found. Creating mock model...")
        model_loader.create_mock_model()
    
    model_info = model_loader.get_model_info()
    print(f"    Model type: {model_info['type']}")
    
    # Initialize predictor
    print("[4/6] Initializing AI predictor...")
    predictor = MalwarePredictor(model_loader)
    
    # Initialize scanner
    print("[5/6] Initializing file scanner...")
    scanner = FileScanner(
        predictor=predictor,
        fingerprint=fingerprint,
        logger=logger,
        max_workers=4
    )
    
    # Initialize file system monitor
    print("[6/6] Initializing file system monitor...")
    monitor = FileSystemMonitor(
        scanner=scanner,
        logger=logger
    )
    
    print()
    print("✓ All components initialized successfully!")
    print()
    
    return scanner, monitor, logger, fingerprint


def print_usage():
    """Print usage information."""
    print("""
Usage:
    python -m lightav.main [OPTIONS]

Options:
    --gui           Launch graphical user interface (default)
    --quick-scan    Perform a quick scan from CLI
    --full-scan     Perform a full scan from CLI
    --scan PATH     Scan a specific directory from CLI
    --monitor       Start real-time monitoring from CLI
    --help          Show this help message

Examples:
    python -m lightav.main
    python -m lightav.main --gui
    python -m lightav.main --quick-scan
    python -m lightav.main --scan /home/user/Downloads
    """)


def cli_scan(scanner, scan_type: str, target_path: str = None):
    """
    Run a scan from command line.
    
    Args:
        scanner: FileScanner instance
        scan_type: Type of scan (quick, full, custom)
        target_path: Optional target path for custom scan
    """
    print(f"\nStarting {scan_type} scan...")
    print("-" * 60)
    
    def progress_callback(progress, result):
        if result.get('scanned', False):
            status = "THREAT" if result.get('is_malicious', False) else "CLEAN"
            confidence = result.get('confidence', 0.0)
            print(f"[{status}] {result['path']} ({confidence:.1%})")
    
    try:
        if scan_type == "quick":
            summary = scanner.quick_scan(progress_callback)
        elif scan_type == "full":
            summary = scanner.full_scan(progress_callback)
        elif scan_type == "custom" and target_path:
            summary = scanner.scan_directory(target_path, True, progress_callback)
        else:
            print("Invalid scan configuration")
            return
        
        print("-" * 60)
        print(f"\n✓ Scan Complete!")
        print(f"  Files scanned: {summary['files_scanned']}")
        print(f"  Threats found: {summary['threats_found']}")
        print(f"  Files skipped: {summary['files_skipped']}")
        print(f"  Duration: {summary['duration']:.2f} seconds")
        
        if summary['threats_found'] > 0:
            print(f"\n⚠️  {summary['threats_found']} threat(s) detected and quarantined!")
        
    except KeyboardInterrupt:
        print("\n\nScan interrupted by user")
        scanner.stop_scanning()


def cli_monitor(monitor, logger):
    """
    Run real-time monitoring from command line.
    
    Args:
        monitor: FileSystemMonitor instance
        logger: AVLogger instance
    """
    print("\nStarting real-time file system monitoring...")
    print("Press Ctrl+C to stop\n")
    
    def monitor_callback(result):
        if result.get('is_malicious', False):
            print(f"⚠️  THREAT DETECTED: {result['path']}")
            print(f"   Confidence: {result['confidence']:.1%}")
            print(f"   Action: {result.get('action', 'none')}\n")
    
    monitor.scan_callback = monitor_callback
    
    try:
        monitor.start_monitoring()
        
        # Keep running until interrupted
        import time
        while True:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\n\nStopping monitor...")
        monitor.stop_monitoring()
        print("Monitor stopped")


def main():
    """Main entry point."""
    # Parse command line arguments
    args = sys.argv[1:]
    
    if "--help" in args or "-h" in args:
        print_usage()
        return
    
    # Initialize components
    scanner, monitor, logger, fingerprint = initialize_components()
    
    # Determine mode
    if "--quick-scan" in args:
        cli_scan(scanner, "quick")
        
    elif "--full-scan" in args:
        cli_scan(scanner, "full")
        
    elif "--scan" in args:
        try:
            idx = args.index("--scan")
            target_path = args[idx + 1]
            cli_scan(scanner, "custom", target_path)
        except (IndexError, ValueError):
            print("Error: --scan requires a path argument")
            print_usage()
            
    elif "--monitor" in args:
        cli_monitor(monitor, logger)
        
    else:
        # Default: launch GUI
        print("Launching GUI...")
        print("Close the GUI window to exit.\n")
        run_gui(scanner, monitor, logger, fingerprint)


if __name__ == "__main__":
    main()
