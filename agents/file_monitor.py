"""
File Monitor - Optimized for performance
"""
import os
import threading
import time
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Callable
from collections import deque
import logging

logger = logging.getLogger(__name__)

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler, FileSystemEvent
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False
    logger.warning("Watchdog not available")


class FileEventHandler(FileSystemEventHandler):
    """Optimized file event handler with throttling."""
    
    def __init__(self, callback: Callable, file_monitor: 'FileMonitor'):
        super().__init__()
        self.callback = callback
        self.file_monitor = file_monitor
        self.last_events: Dict[str, float] = {}
        self.throttle_seconds = 2  # Ignore duplicate events within 2 seconds
    
    def _should_process(self, path: str) -> bool:
        """Throttle duplicate events."""
        current_time = time.time()
        last_time = self.last_events.get(path, 0)
        
        if current_time - last_time < self.throttle_seconds:
            return False
        
        self.last_events[path] = current_time
        
        # Cleanup old entries
        if len(self.last_events) > 1000:
            cutoff = current_time - 60
            self.last_events = {k: v for k, v in self.last_events.items() if v > cutoff}
        
        return True
    
    def _create_event(self, event: FileSystemEvent, event_type: str) -> dict:
        """Create event dict efficiently."""
        return {
            "type": f"file_{event_type}",
            "data": {
                "path": event.src_path,
                "is_directory": event.is_directory,
                "event_type": event_type,
                "name": os.path.basename(event.src_path),
                "extension": os.path.splitext(event.src_path)[1].lower(),
                "timestamp": datetime.now().isoformat()
            },
            "analysis": self.file_monitor.check_suspicious(event.src_path, event_type),
            "timestamp": datetime.now().isoformat()
        }
    
    def on_created(self, event):
        if not event.is_directory and self._should_process(event.src_path):
            self.callback(self._create_event(event, "created"))
    
    def on_modified(self, event):
        # Skip most modifications to reduce noise
        if not event.is_directory and self._should_process(event.src_path):
            ext = os.path.splitext(event.src_path)[1].lower()
            # Only track modifications to suspicious file types
            if ext in ['.exe', '.dll', '.bat', '.ps1', '.vbs']:
                self.callback(self._create_event(event, "modified"))
    
    def on_deleted(self, event):
        if not event.is_directory and self._should_process(event.src_path):
            self.callback(self._create_event(event, "deleted"))


class FileMonitor:
    """
    Monitors file system - optimized version.
    """
    
    def __init__(self, callback: Optional[Callable] = None, watched_paths: List[str] = None):
        self.callback = callback
        self.running = False
        self.observers: List = []
        self.watched_paths = watched_paths or []
        self.file_history: deque = deque(maxlen=200)  # Use deque for efficient append
        
        # Pre-defined sets for faster lookup
        self.suspicious_extensions = frozenset([
            ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js",
            ".hta", ".scr", ".pif", ".msi", ".jar", ".wsf"
        ])
        
        self.ransomware_extensions = frozenset([
            ".encrypted", ".locked", ".crypto", ".crypt", ".enc",
            ".locky", ".cerber", ".zepto"
        ])
        
        self.suspicious_locations = frozenset(["temp", "tmp", "startup", "downloads"])
    
    def get_file_info(self, filepath: str) -> dict:
        """Get basic file info efficiently."""
        try:
            path = Path(filepath)
            if not path.exists():
                return {"exists": False}
            
            stat = path.stat()
            return {
                "exists": True,
                "name": path.name,
                "extension": path.suffix.lower(),
                "size_bytes": stat.st_size,
                "size_kb": round(stat.st_size / 1024, 2),
                "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                "parent_dir": str(path.parent)
            }
        except Exception:
            return {"exists": False}
    
    def check_suspicious(self, filepath: str, event_type: str) -> dict:
        """Fast suspicious file check."""
        risk_factors = []
        risk_score = 0
        
        filepath_lower = filepath.lower()
        extension = os.path.splitext(filepath)[1].lower()
        
        # Check extensions
        if extension in self.suspicious_extensions:
            risk_factors.append(f"Suspicious extension: {extension}")
            risk_score += 25
        
        if extension in self.ransomware_extensions:
            risk_factors.append(f"Ransomware extension: {extension}")
            risk_score += 50
        
        # Check locations
        for loc in self.suspicious_locations:
            if loc in filepath_lower:
                risk_factors.append(f"Suspicious location: {loc}")
                risk_score += 20
                break
        
        # Executable in user directory
        if event_type == "created" and extension in [".exe", ".dll"]:
            if "users" in filepath_lower and "program files" not in filepath_lower:
                risk_factors.append("Executable in user directory")
                risk_score += 30
        
        return {
            "is_suspicious": risk_score >= 30,
            "risk_score": min(risk_score, 100),
            "risk_factors": risk_factors,
            "filepath": filepath,
            "event_type": event_type
        }
    
    def _process_event(self, event: dict):
        """Process file events."""
        self.file_history.append(event)
        
        if self.callback:
            self.callback(event)
    
    def start(self):
        """Start file monitoring."""
        if self.running:
            return
        
        self.running = True
        
        if WATCHDOG_AVAILABLE and self.watched_paths:
            for path in self.watched_paths:
                if os.path.exists(path):
                    try:
                        observer = Observer()
                        handler = FileEventHandler(self._process_event, self)
                        # Don't recurse too deep
                        observer.schedule(handler, path, recursive=False)
                        observer.start()
                        self.observers.append(observer)
                        logger.info(f"File monitor started for: {path}")
                    except Exception as e:
                        logger.error(f"Could not start file monitor for {path}: {e}")
    
    def stop(self):
        """Stop file monitoring."""
        self.running = False
        for observer in self.observers:
            try:
                observer.stop()
                observer.join(timeout=1)
            except:
                pass
        self.observers.clear()
        logger.info("File monitor stopped")
    
    def scan_directory(self, directory: str) -> List[dict]:
        """Scan directory for suspicious files - limited depth."""
        suspicious_files = []
        
        try:
            # Only scan top level + 1 depth
            for root, dirs, files in os.walk(directory):
                # Skip deep directories
                depth = root.replace(directory, '').count(os.sep)
                if depth > 1:
                    dirs.clear()
                    continue
                
                # Skip system directories
                dirs[:] = [d for d in dirs if d not in ['.git', '__pycache__', 'node_modules', 'venv']]
                
                for file in files[:100]:  # Limit files per directory
                    filepath = os.path.join(root, file)
                    analysis = self.check_suspicious(filepath, "scan")
                    
                    if analysis["is_suspicious"]:
                        suspicious_files.append({
                            "path": filepath,
                            "analysis": analysis
                        })
                        
                        if len(suspicious_files) >= 50:  # Limit results
                            return suspicious_files
                            
        except PermissionError:
            pass
        
        return suspicious_files
