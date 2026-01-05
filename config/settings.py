"""
AI-EDR System Configuration Settings
"""
import os
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).parent.parent
DATA_DIR = BASE_DIR / "data"
LOGS_DIR = BASE_DIR / "logs"
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports"

# Create directories if they don't exist
for dir_path in [DATA_DIR, LOGS_DIR, MODELS_DIR, REPORTS_DIR]:
    dir_path.mkdir(exist_ok=True)

# Database Settings
DATABASE_PATH = DATA_DIR / "edr_database.db"

# Agent Settings
AGENT_CONFIG = {
    "collection_interval": 2,  # seconds
    "process_monitoring": True,
    "network_monitoring": True,
    "file_monitoring": True,
    "monitored_directories": [
        os.path.expanduser("~"),
        "C:\\Windows\\System32",
        "C:\\Program Files",
    ],
}

# AI Detection Settings
AI_CONFIG = {
    "model_type": "isolation_forest",  # Options: isolation_forest, random_forest, svm
    "contamination": 0.1,  # Expected proportion of outliers
    "n_estimators": 100,
    "anomaly_threshold": -0.5,
    "confidence_threshold": 0.7,
}

# Risk Scoring Settings
RISK_CONFIG = {
    "low_threshold": 30,
    "medium_threshold": 60,
    "high_threshold": 80,
    "critical_threshold": 95,
}

# Alert Settings
ALERT_CONFIG = {
    "enable_sound": True,
    "enable_popup": True,
    "log_alerts": True,
    "alert_cooldown": 60,  # seconds between same alerts
}

# Response Settings
RESPONSE_CONFIG = {
    "auto_response_enabled": True,
    "kill_malicious_process": True,
    "quarantine_files": True,
    "block_network": False,  # Dangerous - disabled by default
}

# Logging Settings
LOG_CONFIG = {
    "level": "INFO",
    "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    "max_file_size": 10 * 1024 * 1024,  # 10MB
    "backup_count": 5,
}

# GUI Settings
GUI_CONFIG = {
    "theme": "dark-blue",
    "window_size": "1400x900",
    "refresh_rate": 1000,  # milliseconds
}

# Suspicious Indicators
SUSPICIOUS_PROCESSES = [
    "mimikatz", "psexec", "nc.exe", "netcat", "powershell -enc",
    "cmd.exe /c", "wscript", "cscript", "mshta", "regsvr32",
    "certutil", "bitsadmin", "wget", "curl"
]

SUSPICIOUS_PORTS = [4444, 5555, 6666, 1337, 31337, 8080, 9999]

SUSPICIOUS_EXTENSIONS = [
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".hta", ".scr", ".pif", ".msi"
]

# Whitelist (known safe)
WHITELISTED_PROCESSES = [
    "svchost.exe", "explorer.exe", "System", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe"
]

