"""
Logger - Centralized logging for the EDR system
"""
import logging
import logging.handlers
from datetime import datetime
from pathlib import Path
from typing import Optional
import sys

try:
    from colorama import init, Fore, Style
    init()
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False


class ColoredFormatter(logging.Formatter):
    """Custom formatter with colors for console output."""
    
    COLORS = {
        'DEBUG': Fore.CYAN if COLORAMA_AVAILABLE else '',
        'INFO': Fore.GREEN if COLORAMA_AVAILABLE else '',
        'WARNING': Fore.YELLOW if COLORAMA_AVAILABLE else '',
        'ERROR': Fore.RED if COLORAMA_AVAILABLE else '',
        'CRITICAL': Fore.RED + Style.BRIGHT if COLORAMA_AVAILABLE else ''
    }
    RESET = Style.RESET_ALL if COLORAMA_AVAILABLE else ''
    
    def format(self, record):
        color = self.COLORS.get(record.levelname, '')
        record.levelname = f"{color}{record.levelname}{self.RESET}"
        return super().format(record)


class EDRLogger:
    """
    Centralized logger for the EDR system.
    Supports file and console logging with rotation.
    """
    
    def __init__(self, name: str = "EDR", log_dir: str = "logs", 
                 level: int = logging.INFO, console: bool = True):
        self.name = name
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.level = level
        
        self.logger = logging.getLogger(name)
        self.logger.setLevel(level)
        self.logger.handlers.clear()
        
        # File handler with rotation
        log_file = self.log_dir / f"{name.lower()}_{datetime.now().strftime('%Y%m%d')}.log"
        file_handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=10 * 1024 * 1024,  # 10MB
            backupCount=5,
            encoding='utf-8'
        )
        file_handler.setLevel(level)
        file_formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        file_handler.setFormatter(file_formatter)
        self.logger.addHandler(file_handler)
        
        # Console handler
        if console:
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setLevel(level)
            console_formatter = ColoredFormatter(
                '%(asctime)s - %(levelname)s - %(message)s',
                datefmt='%H:%M:%S'
            )
            console_handler.setFormatter(console_formatter)
            self.logger.addHandler(console_handler)
        
        # Security event log (separate file)
        security_file = self.log_dir / "security_events.log"
        security_handler = logging.handlers.RotatingFileHandler(
            security_file,
            maxBytes=50 * 1024 * 1024,  # 50MB
            backupCount=10,
            encoding='utf-8'
        )
        security_handler.setLevel(logging.WARNING)
        security_formatter = logging.Formatter(
            '%(asctime)s - SECURITY - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        security_handler.setFormatter(security_formatter)
        self.security_logger = logging.getLogger(f"{name}_security")
        self.security_logger.addHandler(security_handler)
        self.security_logger.setLevel(logging.WARNING)
    
    def debug(self, message: str):
        """Log debug message."""
        self.logger.debug(message)
    
    def info(self, message: str):
        """Log info message."""
        self.logger.info(message)
    
    def warning(self, message: str):
        """Log warning message."""
        self.logger.warning(message)
    
    def error(self, message: str):
        """Log error message."""
        self.logger.error(message)
    
    def critical(self, message: str):
        """Log critical message."""
        self.logger.critical(message)
    
    def security_event(self, event_type: str, details: dict, risk_level: str = "INFO"):
        """Log a security event."""
        message = f"[{event_type}] Risk: {risk_level} | {details}"
        
        if risk_level in ["CRITICAL", "HIGH"]:
            self.security_logger.critical(message)
            self.logger.critical(f"SECURITY: {message}")
        elif risk_level == "MEDIUM":
            self.security_logger.warning(message)
            self.logger.warning(f"SECURITY: {message}")
        else:
            self.security_logger.info(message)
            self.logger.info(f"SECURITY: {message}")
    
    def alert(self, alert_id: str, risk_score: float, risk_level: str, details: str):
        """Log an alert."""
        message = f"ALERT [{alert_id}] Score: {risk_score:.1f} Level: {risk_level} | {details}"
        
        if risk_level in ["CRITICAL", "HIGH"]:
            self.logger.critical(message)
        elif risk_level == "MEDIUM":
            self.logger.warning(message)
        else:
            self.logger.info(message)
        
        self.security_logger.warning(message)
    
    def action(self, action_type: str, target: str, result: str, success: bool):
        """Log a response action."""
        status = "SUCCESS" if success else "FAILED"
        message = f"ACTION [{status}] {action_type} on {target}: {result}"
        
        if success:
            self.logger.info(message)
        else:
            self.logger.error(message)
        
        self.security_logger.warning(message)
    
    def get_log_files(self) -> list:
        """Get list of log files."""
        return list(self.log_dir.glob("*.log"))
    
    def get_recent_logs(self, lines: int = 100) -> list:
        """Get recent log entries."""
        log_file = self.log_dir / f"{self.name.lower()}_{datetime.now().strftime('%Y%m%d')}.log"
        
        if not log_file.exists():
            return []
        
        with open(log_file, 'r', encoding='utf-8') as f:
            all_lines = f.readlines()
            return all_lines[-lines:]


def setup_logger(name: str = "EDR", log_dir: str = "logs", 
                 level: str = "INFO", console: bool = True) -> EDRLogger:
    """Setup and return the EDR logger."""
    level_map = {
        "DEBUG": logging.DEBUG,
        "INFO": logging.INFO,
        "WARNING": logging.WARNING,
        "ERROR": logging.ERROR,
        "CRITICAL": logging.CRITICAL
    }
    
    log_level = level_map.get(level.upper(), logging.INFO)
    return EDRLogger(name, log_dir, log_level, console)

