# 🛡️ LightAV - AI-Driven Lightweight Antivirus

LightAV is a lightweight, AI-powered antivirus solution developed using Python, designed to deliver effective malware detection with minimal impact on system performance. Unlike traditional antivirus programs that consume excessive CPU and memory resources, LightAV leverages machine learning for intelligent threat detection while using system resources efficiently.

## ✨ Features

### Core Functionality
- **AI-Powered Detection**: Uses machine learning models (LightGBM, Random Forest, LSTM) for intelligent malware classification
- **Real-Time Protection**: Monitors file system events and scans new/modified files automatically
- **On-Demand Scanning**: Quick scan, full scan, and custom directory scan options
- **File Fingerprinting**: SHA256-based file tracking to avoid redundant scans
- **Adaptive Scheduling**: Automatically pauses scans when system load is high
- **Threat Quarantine**: Automatically isolates detected malware
- **Comprehensive Logging**: Detailed logs for scans, threats, and system performance

### AI Engine
- Support for multiple ML frameworks: ONNX Runtime, TensorFlow Lite, scikit-learn, LightGBM
- Fast local inference with optimized models
- Static and behavioral feature extraction
- Entropy analysis, byte distribution statistics, and file metadata analysis
- Heuristic fallback when models are unavailable

### User Interface
- Modern PyQt5 GUI with dark/light mode themes
- Real-time scan progress tracking
- Interactive threat log viewer
- System resource monitoring (CPU/memory usage)
- Tabbed interface for scanner, monitor, threats, and statistics

## 📁 Project Structure

```
lightav/
├── core/
│   ├── __init__.py
│   ├── scanner.py          # File scanning engine
│   ├── monitor.py          # Real-time file system monitoring
│   └── fingerprint.py      # SHA256 file fingerprinting
├── ai/
│   ├── __init__.py
│   ├── model_loader.py     # ML model loading (ONNX/TFLite/sklearn)
│   └── predictor.py        # Malware classification engine
├── ui/
│   ├── __init__.py
│   └── gui.py              # PyQt5 graphical interface
├── utils/
│   ├── __init__.py
│   └── logger.py           # Structured logging system
├── logs/                   # Application logs
├── quarantine/             # Quarantined malware
├── models/                 # ML model files (optional)
├── main.py                 # Application entry point
├── fingerprint_db.json     # File fingerprint database
└── requirements.txt        # Python dependencies
```

## 🚀 Installation

### Prerequisites
- Python 3.8 or higher
- pip package manager
- Linux, macOS, or Windows

### Step 1: Clone the repository
```bash
cd /workspace
```

### Step 2: Install dependencies
```bash
pip install -r lightav/requirements.txt
```

**Note**: Some ML libraries are optional. For minimal installation:
```bash
pip install watchdog psutil PyQt5 numpy
```

### Step 3: Create required directories
```bash
mkdir -p lightav/logs lightav/quarantine lightav/models
```

## 📖 Usage

### GUI Mode (Default)
Launch the graphical interface:
```bash
python -m lightav.main
```
or simply:
```bash
python -m lightav.main --gui
```

The GUI provides:
- **Scanner Tab**: Quick scan, full scan, and custom directory scan
- **Real-time Protection Tab**: Enable/disable file system monitoring
- **Threat Log Tab**: View detected threats and actions taken
- **Statistics Tab**: Monitor system resource usage and scan statistics

### Command-Line Interface

#### Quick Scan
Scan common user directories (Downloads, Desktop, Documents):
```bash
python -m lightav.main --quick-scan
```

#### Full Scan
Scan the entire home directory:
```bash
python -m lightav.main --full-scan
```

#### Custom Directory Scan
Scan a specific directory:
```bash
python -m lightav.main --scan /path/to/directory
```

#### Real-Time Monitoring
Enable real-time file system monitoring:
```bash
python -m lightav.main --monitor
```

Press `Ctrl+C` to stop monitoring.

## 🤖 AI Models

### Using Pretrained Models
LightAV supports multiple ML model formats:

1. **ONNX Models** (`.onnx`): Place in `lightav/models/`
2. **TensorFlow Lite** (`.tflite`): Place in `lightav/models/`
3. **scikit-learn** (`.pkl`, `.pickle`): Place in `lightav/models/`
4. **LightGBM** (`.txt`, `.model`): Place in `lightav/models/`

Example:
```bash
# Download or train your model
cp your_model.onnx lightav/models/

# LightAV will auto-detect and load it
python -m lightav.main
```

### Training Your Own Models
You can train models on datasets like:
- **EMBER**: Elastic Malware Benchmark for Empowering Researchers
- **VirusShare**: Malware repository
- **Custom datasets**: Collect benign and malicious samples

Features extracted by LightAV:
- Shannon entropy
- File size (normalized)
- Byte distribution statistics (mean, std)
- Printable character ratio
- Null byte ratio
- High byte ratio
- Longest byte sequence
- File extension risk score

### Mock Model (Demo)
If no model is available, LightAV creates a mock model using heuristics:
- High entropy detection (packed/encrypted files)
- Executable file risk assessment
- File extension analysis

## 📊 Features Overview

### Scanner Module (`core/scanner.py`)
- Multithreaded scanning with configurable worker pool
- Adaptive scan scheduling based on CPU/memory load
- File size limits (skips files >100MB by default)
- Progress callbacks for GUI integration
- Automatic threat quarantine

### Monitor Module (`core/monitor.py`)
- Watchdog-based file system monitoring
- Debouncing to avoid duplicate scans
- Asynchronous file scanning
- Customizable watch paths
- Real-time threat alerts

### Fingerprint Module (`core/fingerprint.py`)
- SHA256 hash-based file identification
- Modification time tracking
- File size verification
- Persistent JSON database
- Smart scan skipping for unchanged files

### AI Predictor (`ai/predictor.py`)
- Feature extraction from raw bytes
- Entropy calculation (Shannon)
- Byte sequence analysis
- Extension-based risk scoring
- Confidence-based classification

### Logger Module (`utils/logger.py`)
- Separate logs for scans, threats, and system events
- Structured JSON logging for threats
- Recent threat retrieval
- Log rotation support
- Console and file output

## ⚙️ Configuration

### Scanner Settings
Edit `lightav/core/scanner.py`:
```python
self.max_workers = 4              # Thread pool size
self.cpu_threshold = 80.0         # Pause scan if CPU > 80%
self.memory_threshold = 85.0      # Pause scan if memory > 85%
```

### Monitoring Settings
Edit `lightav/core/monitor.py`:
```python
self.debounce_time = 5            # Seconds between scans of same file
```

### Feature Extraction
Edit `lightav/ai/predictor.py` to customize:
- Feature vector size
- Byte analysis depth
- Extension risk scores

## 🔒 Security Considerations

**Important**: LightAV is a demonstration project and should NOT be used as the sole security solution for production systems. It is designed for:
- Educational purposes
- Research and development
- Proof-of-concept implementations
- Security awareness training

For production environments, use established antivirus solutions.

## 🛠️ Development

### Running Tests
```bash
# Test scanner
python -c "from lightav.core.scanner import FileScanner; print('Scanner OK')"

# Test AI predictor
python -c "from lightav.ai.predictor import MalwarePredictor; print('Predictor OK')"
```

### Adding Custom Features
1. **Custom ML Model**: Implement in `ai/model_loader.py`
2. **New Scan Type**: Add to `core/scanner.py`
3. **GUI Enhancements**: Modify `ui/gui.py`
4. **Logging Extensions**: Update `utils/logger.py`

## 📝 Logs and Quarantine

### Log Files
Located in `lightav/logs/`:
- `scans.log`: Scan operations and results
- `threats.log`: Detected threats (JSON format)
- `system.log`: System events and errors

### Quarantine
Detected malware is moved to `lightav/quarantine/` with format:
```
YYYYMMDD_HHMMSS_originalfilename
```

**Warning**: Handle quarantined files with care. Do not execute or extract them.

## 🎨 GUI Features

### Dark/Light Mode
Toggle theme using the moon/sun button in the header.

### Scan Operations
- **Quick Scan**: Fast scan of common locations
- **Full Scan**: Comprehensive home directory scan
- **Custom Scan**: Choose any directory
- **Stop Scan**: Gracefully halt running scans

### Real-Time Protection
- Monitor Downloads, Desktop, and Documents folders
- Automatic scanning of new/modified files
- Instant threat alerts

### Threat Management
- View all detected threats
- Timestamps and confidence scores
- Actions taken (quarantined, etc.)
- Clear logs functionality

### System Statistics
- Real-time CPU usage
- Memory consumption
- Scan statistics (total, clean, malicious)

## 🤝 Contributing

Contributions are welcome! Areas for improvement:
- Additional ML model support
- Enhanced feature extraction
- Performance optimizations
- Cross-platform compatibility
- Unit tests and CI/CD
- Documentation improvements

## 📄 License

This project is provided as-is for educational purposes. No warranty is provided.

## 🙏 Acknowledgments

- **Watchdog**: File system monitoring library
- **PyQt5**: GUI framework
- **ONNX Runtime**: AI model inference
- **psutil**: System resource monitoring
- **scikit-learn**: Machine learning framework

## 📧 Support

For issues, questions, or suggestions:
1. Check the documentation
2. Review existing code comments
3. Examine log files in `lightav/logs/`

---

**Built with ❤️ for cybersecurity education and research**

## 🎯 Quick Start Example

```bash
# Install dependencies
pip install -r lightav/requirements.txt

# Launch GUI
python -m lightav.main

# Or run a quick scan from CLI
python -m lightav.main --quick-scan

# Or enable real-time protection
python -m lightav.main --monitor
```

Enjoy using LightAV! 🛡️
