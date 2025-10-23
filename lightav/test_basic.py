#!/usr/bin/env python3
"""
Basic test script to verify LightAV structure without full dependencies.
This helps verify the project is correctly set up before installing dependencies.
"""

import os
import sys
from pathlib import Path

# Add project to path
sys.path.insert(0, str(Path(__file__).parent.parent))

def test_structure():
    """Test that all required directories and files exist."""
    print("Testing LightAV Project Structure")
    print("=" * 60)
    
    base_dir = Path(__file__).parent
    
    # Check directories
    required_dirs = [
        'core', 'ai', 'ui', 'utils', 'logs', 'quarantine'
    ]
    
    print("\n✓ Checking directories...")
    for dir_name in required_dirs:
        dir_path = base_dir / dir_name
        status = "✓" if dir_path.exists() else "✗"
        print(f"  {status} {dir_name}/")
    
    # Check Python modules
    required_files = [
        'main.py',
        'requirements.txt',
        'core/__init__.py',
        'core/scanner.py',
        'core/monitor.py',
        'core/fingerprint.py',
        'ai/__init__.py',
        'ai/model_loader.py',
        'ai/predictor.py',
        'ui/__init__.py',
        'ui/gui.py',
        'utils/__init__.py',
        'utils/logger.py',
    ]
    
    print("\n✓ Checking Python modules...")
    all_exist = True
    for file_path in required_files:
        full_path = base_dir / file_path
        exists = full_path.exists()
        status = "✓" if exists else "✗"
        print(f"  {status} {file_path}")
        if not exists:
            all_exist = False
    
    # Count lines of code
    print("\n✓ Code Statistics...")
    total_lines = 0
    for py_file in base_dir.rglob("*.py"):
        if '__pycache__' not in str(py_file):
            with open(py_file, 'r') as f:
                lines = len(f.readlines())
                total_lines += lines
    
    print(f"  Total lines of Python code: {total_lines}")
    
    print("\n" + "=" * 60)
    if all_exist:
        print("✓ Project structure is complete!")
        print("\nNext steps:")
        print("1. Install dependencies: pip install -r requirements.txt")
        print("2. Run the application: python -m lightav.main")
    else:
        print("✗ Some files are missing!")
    
    return all_exist

if __name__ == "__main__":
    success = test_structure()
    sys.exit(0 if success else 1)
