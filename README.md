# 🛡️ AI-EDR: AI-Based Endpoint Detection and Response System

A comprehensive, AI-powered Endpoint Detection and Response (EDR) system built in Python. This system monitors endpoint behavior, detects anomalies using machine learning, and responds automatically to potential security threats.

## 🌟 Features

### Core Capabilities
- **Real-time Process Monitoring** - Track process creation, termination, CPU/memory usage, and parent-child relationships
- **Network Connection Monitoring** - Monitor all network connections, detect suspicious ports and IPs
- **File System Monitoring** - Watch for file creation, modification, and deletion events
- **AI-Powered Detection** - Machine learning models for anomaly detection (Isolation Forest, Random Forest, One-Class SVM)
- **Risk Scoring Engine** - Comprehensive risk assessment combining rule-based and AI analysis
- **Automated Response** - Automatic process termination, file quarantine, and network blocking
- **Modern GUI Dashboard** - Beautiful, dark-themed interface for monitoring and control

### Security Features
- Process behavior analysis
- Network traffic analysis
- File integrity monitoring
- Ransomware detection indicators
- Encoded PowerShell detection
- Suspicious port monitoring
- Parent-child process validation

## 📋 Requirements

- Python 3.8 or higher
- Windows 10/11 (some features are Windows-specific)
- Administrator privileges (for full functionality)

## 🚀 Installation

1. **Clone or download the project**

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application**
   ```bash
   python main.py
   ```

## 📦 Dependencies

```
psutil>=5.9.0          # System monitoring
watchdog>=3.0.0        # File system monitoring
pandas>=2.0.0          # Data processing
numpy>=1.24.0          # Numerical computing
scikit-learn>=1.3.0    # Machine learning
joblib>=1.3.0          # Model serialization
customtkinter>=5.2.0   # Modern GUI
pillow>=10.0.0         # Image processing
matplotlib>=3.7.0      # Visualization
colorama>=0.4.6        # Colored console output
```

## 🏗️ System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    AI-EDR System                            │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │   Process   │  │   Network   │  │    File     │        │
│  │   Monitor   │  │   Monitor   │  │   Monitor   │        │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘        │
│         │                │                │                │
│         └────────────────┼────────────────┘                │
│                          │                                 │
│                    ┌─────▼─────┐                          │
│                    │ EDR Agent │                          │
│                    └─────┬─────┘                          │
│                          │                                 │
│         ┌────────────────┼────────────────┐               │
│         │                │                │               │
│  ┌──────▼──────┐  ┌──────▼──────┐  ┌──────▼──────┐       │
│  │    Data     │  │     AI      │  │    Risk     │       │
│  │Preprocessor │  │  Detection  │  │   Scorer    │       │
│  └─────────────┘  └─────────────┘  └─────────────┘       │
│                          │                                 │
│         ┌────────────────┼────────────────┐               │
│         │                │                │               │
│  ┌──────▼──────┐  ┌──────▼──────┐  ┌──────▼──────┐       │
│  │   Alert     │  │  Automated  │  │  Database   │       │
│  │   System    │  │  Response   │  │  & Logging  │       │
│  └─────────────┘  └─────────────┘  └─────────────┘       │
│                          │                                 │
│                    ┌─────▼─────┐                          │
│                    │    GUI    │                          │
│                    │ Dashboard │                          │
│                    └───────────┘                          │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

## 📁 Project Structure

```
edr-project/
├── main.py                 # Application entry point
├── requirements.txt        # Python dependencies
├── README.md              # This file
│
├── agents/                # Data collection agents
│   ├── __init__.py
│   ├── edr_agent.py       # Main EDR agent
│   ├── process_monitor.py # Process monitoring
│   ├── network_monitor.py # Network monitoring
│   └── file_monitor.py    # File system monitoring
│
├── ai_engine/             # AI/ML components
│   ├── __init__.py
│   ├── preprocessor.py    # Data preprocessing
│   ├── feature_engineering.py # Feature extraction
│   ├── detection_engine.py    # ML detection
│   └── risk_scorer.py     # Risk scoring
│
├── response/              # Response components
│   ├── __init__.py
│   ├── alerting.py        # Alert management
│   └── auto_response.py   # Automated response
│
├── utils/                 # Utilities
│   ├── __init__.py
│   ├── database.py        # SQLite database
│   ├── logger.py          # Logging system
│   └── reporter.py        # Report generation
│
├── gui/                   # User interface
│   ├── __init__.py
│   └── dashboard.py       # Main GUI dashboard
│
├── core/                  # Core components
│   ├── __init__.py
│   └── controller.py      # Main controller
│
├── config/                # Configuration
│   ├── __init__.py
│   └── settings.py        # System settings
│
├── data/                  # Data storage
├── logs/                  # Log files
├── models/                # Saved ML models
├── reports/               # Generated reports
└── quarantine/            # Quarantined files
```

## 🖥️ GUI Dashboard

The dashboard provides:

- **Dashboard Overview** - Real-time statistics, events, and alerts
- **Process Monitor** - View all running processes with risk indicators
- **Network Monitor** - Track all network connections
- **Alerts View** - Manage security alerts
- **File Monitor** - View file events and quarantine
- **AI Engine** - Train and manage ML models
- **Settings** - Configure system behavior

## 🔧 Configuration

Edit `config/settings.py` to customize:

- Monitoring intervals
- Risk thresholds
- Alert settings
- Response automation
- Watched directories
- Suspicious indicators

## 🤖 AI Detection Models

The system supports multiple ML models:

1. **Isolation Forest** (default) - Unsupervised anomaly detection
2. **Random Forest** - Supervised classification (requires labeled data)
3. **One-Class SVM** - Unsupervised novelty detection

Models automatically train on collected normal behavior data.

## ⚠️ Important Notes

1. **Administrator Privileges** - Some features require admin rights
2. **Performance** - The agent is designed to be lightweight
3. **False Positives** - Initial alerts may include false positives; use feedback to improve
4. **Production Use** - Test thoroughly before deploying in production

## 🔒 Security Considerations

- The system logs sensitive security information
- Ensure proper access controls on the installation directory
- Review automated response settings carefully
- Keep the system updated

## 📊 Reports

Generate reports in multiple formats:
- HTML (beautiful, shareable reports)
- JSON (machine-readable)
- Text (simple, printable)

## 🛠️ Troubleshooting

**Issue: Import errors**
```
Solution: pip install -r requirements.txt
```

**Issue: Access denied errors**
```
Solution: Run as Administrator
```

**Issue: High CPU usage**
```
Solution: Increase collection_interval in settings
```

## 📄 License

This project is for educational purposes. Use responsibly and in accordance with applicable laws.

## 🤝 Contributing

Contributions welcome! Please submit issues and pull requests.

---

**Built with ❤️ for cybersecurity education and research**

