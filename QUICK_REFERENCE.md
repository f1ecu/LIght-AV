# LightAV Quick Reference Card

## 🚀 Installation

```bash
# Minimal installation
pip install watchdog psutil PyQt5 numpy

# Full installation with AI support
pip install -r lightav/requirements.txt

# Verify installation
python3 lightav/test_basic.py
```

## 📋 Common Commands

### GUI Mode
```bash
# Launch the graphical interface
python -m lightav.main
python -m lightav.main --gui
```

### CLI Scans
```bash
# Quick scan (common directories)
python -m lightav.main --quick-scan

# Full system scan
python -m lightav.main --full-scan

# Scan specific directory
python -m lightav.main --scan /path/to/directory
python -m lightav.main --scan ~/Downloads
```

### Real-Time Monitoring
```bash
# Enable file system monitoring
python -m lightav.main --monitor

# Stop with Ctrl+C
```

### Help & Info
```bash
# Show help
python -m lightav.main --help
python -m lightav.main -h
```

## 🧪 Testing & Demo

```bash
# Test project structure
python3 lightav/test_basic.py

# Run full demo
python3 lightav/demo_scan.py

# Run specific demo
python3 lightav/demo_scan.py scanner
python3 lightav/demo_scan.py predictor
python3 lightav/demo_scan.py fingerprint
```

## 📂 File Locations

| Item | Location |
|------|----------|
| Scan logs | `lightav/logs/scans.log` |
| Threat logs | `lightav/logs/threats.log` |
| System logs | `lightav/logs/system.log` |
| Quarantined files | `lightav/quarantine/` |
| Fingerprint DB | `lightav/fingerprint_db.json` |
| AI models | `lightav/models/` |

## 🎨 GUI Controls

### Scanner Tab
- **⚡ Quick Scan**: Scan Downloads, Desktop, Documents
- **🔍 Full Scan**: Scan entire home directory
- **📁 Custom Scan**: Choose directory to scan
- **⏹️ Stop**: Halt current scan

### Real-time Protection Tab
- **▶️ Start Monitoring**: Enable file system monitoring
- **⏹️ Stop Monitoring**: Disable monitoring
- View monitored paths and recent detections

### Threat Log Tab
- **🔄 Refresh**: Update threat list
- **🗑️ Clear Log**: Remove all threat logs
- View timestamp, file, confidence, action

### Statistics Tab
- CPU and memory usage monitoring
- Scan statistics (total files, clean, malicious)
- Real-time resource tracking

## 🔧 Configuration

### Modify Scanner Settings
Edit `lightav/core/scanner.py`:
```python
self.max_workers = 4              # Thread pool size
self.cpu_threshold = 80.0         # Pause if CPU > 80%
self.memory_threshold = 85.0      # Pause if memory > 85%
```

### Modify Monitor Settings
Edit `lightav/core/monitor.py`:
```python
self.debounce_time = 5            # Seconds between scans
```

### Add Custom Scan Paths
Edit monitored paths in `core/monitor.py`:
```python
paths = [
    str(home / "Downloads"),
    str(home / "Desktop"),
    str(home / "Documents"),
    "/custom/path"              # Add custom path
]
```

## 🤖 Using AI Models

### Add Pretrained Model
```bash
# Create models directory
mkdir -p lightav/models

# Copy your model
cp your_model.onnx lightav/models/
cp your_model.tflite lightav/models/
cp your_model.pkl lightav/models/

# LightAV auto-detects on startup
python -m lightav.main
```

### Supported Model Formats
- `.onnx` → ONNX Runtime
- `.tflite` → TensorFlow Lite
- `.pkl`, `.pickle` → scikit-learn
- `.txt`, `.model` → LightGBM

## 📊 Feature Extraction

LightAV extracts 10 features from each file:
1. Shannon entropy (0-8)
2. File size (log-normalized)
3. Byte mean value
4. Byte standard deviation
5. Printable character ratio
6. Null byte ratio
7. High byte ratio (>127)
8. Longest byte sequence
9. File extension risk score
10. Reserved

## 🔒 Security Tips

### Quarantine Management
```bash
# View quarantined files
ls -lh lightav/quarantine/

# Files are named: YYYYMMDD_HHMMSS_originalname
# DO NOT execute or extract quarantined files!
```

### Log Analysis
```bash
# View recent scans
tail -f lightav/logs/scans.log

# View threats (JSON format)
tail -f lightav/logs/threats.log

# View system events
tail -f lightav/logs/system.log

# Search for specific file
grep "filename.exe" lightav/logs/scans.log
```

### Clear Data
```bash
# Clear logs
rm lightav/logs/*.log

# Clear fingerprint database
rm lightav/fingerprint_db.json

# Clear quarantine (CAREFUL!)
rm lightav/quarantine/*
```

## 🐛 Troubleshooting

### PyQt5 Not Available
```bash
# Ubuntu/Debian
sudo apt install python3-pyqt5

# macOS
brew install pyqt5
```

### Permission Denied
```bash
# Run with sudo (not recommended for regular use)
sudo python -m lightav.main --scan /protected/dir
```

### High CPU Usage
```bash
# Reduce worker threads in scanner.py
# Change: self.max_workers = 4
# To:     self.max_workers = 2
```

### Import Errors
```bash
# Ensure correct directory
cd /workspace

# Reinstall dependencies
pip install -r lightav/requirements.txt --upgrade
```

## 📈 Performance Tips

1. **Use Quick Scan** for routine checks
2. **Run Full Scan** during idle time
3. **Enable Real-time Protection** for active monitoring
4. **Reduce max_workers** on slower systems
5. **Skip large files** (already configured at 100MB)

## 🎯 Common Workflows

### Daily Security Check
```bash
python -m lightav.main --quick-scan
```

### Weekly Deep Scan
```bash
python -m lightav.main --full-scan
```

### Scan Downloaded Files
```bash
python -m lightav.main --scan ~/Downloads
```

### Continuous Protection
```bash
# Terminal 1: Start GUI
python -m lightav.main

# Or Terminal 1: Start monitoring
python -m lightav.main --monitor
```

## 📚 Documentation Files

| File | Purpose |
|------|---------|
| `README.md` | Main documentation |
| `SETUP.md` | Installation guide |
| `PROJECT_SUMMARY.md` | Architecture details |
| `QUICK_REFERENCE.md` | This file |

## 🆘 Getting Help

1. Check `--help` flag
2. Review log files in `lightav/logs/`
3. Read documentation
4. Check inline code comments
5. Review demo scripts

## ⚡ Quick Start (TL;DR)

```bash
# 1. Install
pip install watchdog psutil PyQt5 numpy

# 2. Verify
python3 lightav/test_basic.py

# 3. Run
python -m lightav.main
```

---

**Remember**: LightAV is for educational purposes. Do not use as sole security solution in production!

🛡️ **Stay Safe!**
