#!/usr/bin/env python3
"""
LightAV Demo Script
Demonstrates core functionality without GUI dependencies.
"""

import sys
from pathlib import Path
import time

# Add project to path
sys.path.insert(0, str(Path(__file__).parent.parent))

def create_test_files():
    """Create sample test files for demonstration."""
    test_dir = Path("lightav/test_files")
    test_dir.mkdir(exist_ok=True)
    
    # Create a benign text file
    benign_file = test_dir / "benign_document.txt"
    with open(benign_file, 'w') as f:
        f.write("This is a normal text document.\n" * 100)
    
    # Create a suspicious file (high entropy simulation)
    suspicious_file = test_dir / "suspicious.exe"
    with open(suspicious_file, 'wb') as f:
        import random
        # Write random bytes (high entropy)
        f.write(bytes([random.randint(0, 255) for _ in range(10000)]))
    
    print(f"✓ Created test files in {test_dir}")
    return test_dir


def demo_scanner():
    """Demonstrate scanner functionality."""
    print("\n" + "=" * 60)
    print("LightAV Scanner Demo")
    print("=" * 60)
    
    # Import components
    from lightav.utils.logger import AVLogger
    from lightav.core.fingerprint import FileFingerprint
    from lightav.ai.model_loader import ModelLoader
    from lightav.ai.predictor import MalwarePredictor
    from lightav.core.scanner import FileScanner
    
    # Initialize components
    print("\n[1/5] Initializing logger...")
    logger = AVLogger(log_dir="lightav/logs")
    
    print("[2/5] Loading fingerprint database...")
    fingerprint = FileFingerprint(database_path="lightav/fingerprint_db.json")
    
    print("[3/5] Loading AI model...")
    model_loader = ModelLoader(model_dir="lightav/models")
    if not model_loader.auto_load_model():
        print("    Creating mock model for demo...")
        model_loader.create_mock_model()
    
    print("[4/5] Initializing predictor...")
    predictor = MalwarePredictor(model_loader)
    
    print("[5/5] Initializing scanner...")
    scanner = FileScanner(
        predictor=predictor,
        fingerprint=fingerprint,
        logger=logger,
        max_workers=2
    )
    
    print("\n✓ All components initialized!\n")
    
    # Create test files
    test_dir = create_test_files()
    
    # Scan test directory
    print(f"\nScanning {test_dir}...")
    print("-" * 60)
    
    start_time = time.time()
    
    def progress_callback(progress, result):
        if result.get('scanned', False):
            status = "🔴 THREAT" if result.get('is_malicious', False) else "🟢 CLEAN"
            confidence = result.get('confidence', 0.0)
            file_name = Path(result['path']).name
            print(f"{status} | {file_name:30s} | Confidence: {confidence:.1%}")
    
    summary = scanner.scan_directory(
        str(test_dir),
        recursive=False,
        progress_callback=progress_callback
    )
    
    duration = time.time() - start_time
    
    print("-" * 60)
    print(f"\n✓ Scan Complete!")
    print(f"  Files scanned: {summary['files_scanned']}")
    print(f"  Threats found: {summary['threats_found']}")
    print(f"  Duration: {duration:.2f} seconds")
    
    if summary['threats_found'] > 0:
        print(f"\n⚠️  Detected threats have been quarantined to lightav/quarantine/")
    
    # Show fingerprint stats
    print("\nFingerprint Database Statistics:")
    stats = fingerprint.get_statistics()
    print(f"  Total files tracked: {stats['total_files']}")
    print(f"  Clean files: {stats['clean']}")
    print(f"  Malicious files: {stats['malicious']}")
    
    print("\n" + "=" * 60)
    print("Demo complete! Check lightav/logs/ for detailed logs.")
    print("=" * 60)


def demo_predictor():
    """Demonstrate predictor functionality."""
    print("\n" + "=" * 60)
    print("LightAV AI Predictor Demo")
    print("=" * 60)
    
    from lightav.ai.model_loader import ModelLoader
    from lightav.ai.predictor import MalwarePredictor
    
    # Initialize
    print("\nInitializing AI components...")
    model_loader = ModelLoader(model_dir="lightav/models")
    model_loader.create_mock_model()
    predictor = MalwarePredictor(model_loader)
    
    # Create test files
    test_dir = create_test_files()
    
    # Predict on each file
    print("\nAnalyzing files...")
    print("-" * 60)
    
    for file_path in test_dir.glob("*"):
        if file_path.is_file():
            # Extract features
            features = predictor.extract_features(str(file_path))
            
            # Predict
            is_malicious, confidence = predictor.predict(str(file_path))
            
            # Display results
            status = "MALICIOUS" if is_malicious else "BENIGN"
            print(f"\nFile: {file_path.name}")
            print(f"  Entropy: {features[0]:.2f}")
            print(f"  Size: {features[1]:.2f} (log scale)")
            print(f"  Extension Risk: {features[8]:.2f}")
            print(f"  Prediction: {status}")
            print(f"  Confidence: {confidence:.1%}")
    
    print("\n" + "=" * 60)


def demo_fingerprint():
    """Demonstrate fingerprinting functionality."""
    print("\n" + "=" * 60)
    print("LightAV File Fingerprinting Demo")
    print("=" * 60)
    
    from lightav.core.fingerprint import FileFingerprint
    
    # Initialize
    print("\nInitializing fingerprint system...")
    fingerprint = FileFingerprint(database_path="lightav/demo_fingerprints.json")
    
    # Create test file
    test_dir = create_test_files()
    test_file = test_dir / "benign_document.txt"
    
    # Compute hash
    print(f"\nProcessing: {test_file.name}")
    file_hash = fingerprint.compute_hash(str(test_file))
    print(f"  SHA256: {file_hash}")
    
    # Check if needs scan
    needs_scan = fingerprint.needs_scan(str(test_file))
    print(f"  Needs scan: {needs_scan}")
    
    # Add scan result
    fingerprint.add_scan_result(str(test_file), file_hash, False, 0.95)
    print("  ✓ Added to fingerprint database")
    
    # Check again
    needs_scan = fingerprint.needs_scan(str(test_file))
    print(f"  Needs scan after caching: {needs_scan}")
    
    # Get cached result
    cached = fingerprint.get_scan_result(str(test_file))
    if cached:
        print(f"  Cached result: {'MALICIOUS' if cached['is_malicious'] else 'CLEAN'}")
    
    # Statistics
    stats = fingerprint.get_statistics()
    print(f"\nDatabase Statistics:")
    print(f"  Total files: {stats['total_files']}")
    print(f"  Clean: {stats['clean']}")
    print(f"  Malicious: {stats['malicious']}")
    
    print("\n" + "=" * 60)


if __name__ == "__main__":
    print("\n🛡️  LightAV - AI-Driven Lightweight Antivirus")
    print("Demo Script\n")
    
    if len(sys.argv) > 1:
        demo_type = sys.argv[1]
        if demo_type == "scanner":
            demo_scanner()
        elif demo_type == "predictor":
            demo_predictor()
        elif demo_type == "fingerprint":
            demo_fingerprint()
        else:
            print(f"Unknown demo type: {demo_type}")
            print("Usage: python demo_scan.py [scanner|predictor|fingerprint]")
    else:
        # Run all demos
        try:
            demo_scanner()
            input("\nPress Enter to continue to next demo...")
            demo_predictor()
            input("\nPress Enter to continue to next demo...")
            demo_fingerprint()
        except KeyboardInterrupt:
            print("\n\nDemo interrupted by user")
        except Exception as e:
            print(f"\n❌ Error during demo: {e}")
            import traceback
            traceback.print_exc()
    
    print("\n✓ Demo complete!")
