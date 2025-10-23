# LightAV Setup Guide

## Quick Setup

### 1. Install Dependencies

#### Minimal Installation (Core Functionality)
For basic scanning without ML models:
```bash
pip install watchdog psutil PyQt5 numpy
```

#### Full Installation (All Features)
For complete AI functionality:
```bash
pip install -r lightav/requirements.txt
```

**Note**: Some packages like TensorFlow are large (~500MB). Install only what you need.

### 2. Verify Installation
```bash
cd /workspace
python3 lightav/test_basic.py
```

You should see:
```
✓ Project structure is complete!
```

### 3. Run LightAV

#### GUI Mode (Recommended)
```bash
python -m lightav.main
```

#### CLI Quick Scan
```bash
python -m lightav.main --quick-scan
```

#### Help
```bash
python -m lightav.main --help
```

## Detailed Installation

### Ubuntu/Debian
```bash
# Update package list
sudo apt update

# Install Python 3 and pip
sudo apt install python3 python3-pip

# Install dependencies
cd /workspace
pip3 install -r lightav/requirements.txt
```

### macOS
```bash
# Install Homebrew (if not installed)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Install Python 3
brew install python3

# Install dependencies
cd /workspace
pip3 install -r lightav/requirements.txt
```

### Windows
```bash
# Install Python 3.8+ from python.org
# Then in Command Prompt or PowerShell:

cd C:\path\to\workspace
pip install -r lightav\requirements.txt
```

## Configuration

### First Run
On first run, LightAV will:
1. Create log directories
2. Initialize fingerprint database
3. Attempt to load AI models (or create mock model)
4. Launch the GUI

### Directory Structure
After first run:
```
lightav/
├── logs/
│   ├── scans.log
│   ├── threats.log
│   └── system.log
├── quarantine/         # Isolated malware
├── models/             # AI models (optional)
├── fingerprint_db.json # File cache
└── ... (source files)
```

## Using AI Models

### Option 1: Mock Model (Default)
No setup required. LightAV uses heuristic-based detection.

### Option 2: Pretrained Models
1. Download or train a model
2. Place in `lightav/models/`
3. Supported formats:
   - `.onnx` (ONNX Runtime)
   - `.tflite` (TensorFlow Lite)
   - `.pkl` (scikit-learn)
   - `.txt` or `.model` (LightGBM)

Example:
```bash
mkdir -p lightav/models
cp /path/to/malware_detector.onnx lightav/models/
```

LightAV will auto-detect and load it on next run.

### Training Your Own Model
See `TRAINING.md` for instructions on training models with EMBER or custom datasets.

## Troubleshooting

### PyQt5 Installation Issues
If PyQt5 fails to install:
```bash
# Ubuntu/Debian
sudo apt install python3-pyqt5

# macOS
brew install pyqt5

# Or use Tkinter fallback (modify code)
```

### Permission Errors
If you get permission errors during scanning:
```bash
# Run with appropriate permissions
sudo python -m lightav.main --scan /protected/directory
```

**Warning**: Running as root is not recommended for regular use.

### Import Errors
If you see `ModuleNotFoundError`:
```bash
# Ensure you're in the correct directory
cd /workspace

# Reinstall dependencies
pip install -r lightav/requirements.txt --upgrade
```

### High CPU Usage
LightAV is designed to be lightweight, but if you experience high CPU:
1. Reduce `max_workers` in `core/scanner.py`
2. Increase `cpu_threshold` to pause scans earlier
3. Limit scan scope (use Quick Scan instead of Full Scan)

## Performance Tuning

### Scanner Settings
Edit `lightav/core/scanner.py`:
```python
self.max_workers = 2              # Reduce for lower CPU usage
self.cpu_threshold = 70.0         # Pause at lower CPU %
self.memory_threshold = 80.0      # Pause at lower memory %
```

### Monitor Settings
Edit `lightav/core/monitor.py`:
```python
self.debounce_time = 10           # Increase to reduce scans
```

## Uninstallation

### Remove Application
```bash
cd /workspace
rm -rf lightav/
```

### Remove Dependencies
```bash
pip uninstall watchdog psutil PyQt5 numpy onnxruntime tensorflow scikit-learn lightgbm -y
```

## Next Steps

- Read `README.md` for feature overview
- Run `python -m lightav.main --help` for CLI options
- Check `lightav/logs/` for scan results
- Review `lightav/quarantine/` for isolated threats

## Support

For issues:
1. Check `lightav/logs/system.log`
2. Verify all dependencies are installed
3. Ensure Python 3.8+ is being used
4. Review error messages carefully

---

**Ready to go? Launch LightAV:**
```bash
python -m lightav.main
```
