"""
EDR Controller - Optimized main controller
"""
import threading
import os
from datetime import datetime
from typing import List, Dict, Optional
from pathlib import Path
from collections import deque
import logging
import json

from agents.edr_agent import EDRAgent
from ai_engine.detection_engine import AIDetectionEngine
from ai_engine.risk_scorer import RiskScorer
from response.alerting import AlertSystem
from response.auto_response import AutomatedResponse
from utils.database import Database
from utils.logger import setup_logger
from utils.reporter import ReportGenerator
from utils.mitre import tag_mitre

logger = logging.getLogger(__name__)


class EDRController:
    """
    Main controller - optimized for performance.
    """
    
    def __init__(self, config: Optional[dict] = None):
        self.config = config or {}
        
        # Setup logging
        self.logger = setup_logger("EDR", "logs", "INFO", console=True)
        
        # Initialize components lazily
        self.database = Database("data/edr_database.db")
        self.reporter = ReportGenerator("reports")
        
        # Watched paths - minimal by default
        watched_paths = self.config.get("watched_paths", [
            os.path.expanduser("~\\Downloads"),
        ])
        
        # Initialize agent
        self.agent = EDRAgent(callback=self._on_event, watched_paths=watched_paths)
        
        # Initialize AI (lazy)
        self.detection_engine = AIDetectionEngine(model_type="isolation_forest")
        self.risk_scorer = RiskScorer()
        
        # Initialize response
        self.alert_system = AlertSystem(callback=self._on_alert)
        self.auto_response = AutomatedResponse(quarantine_dir="quarantine")
        self.settings_path = Path("data/user_settings.json")
        
        # State
        self._running = False
        self._lock = threading.Lock()
        
        # Training data - limited size
        self._training_events: deque = deque(maxlen=1000)
        
        # Event throttling
        self._last_db_write = 0
        self._db_write_interval = 5  # Write to DB every 5 seconds max
        self._pending_events: List[dict] = []
        
        # Load user settings (persisted toggles)
        self._load_user_settings()
        self.logger.info("EDR Controller initialized")

        # Simple built-in threat intel stubs (extendable)
        self.ti_bad_ips = set([
            "1.2.3.4",  # example placeholders
            "8.8.8.8"
        ])
        self.ti_bad_domains = set([
            "malicious.test"
        ])
        self.ti_bad_hashes = set()
    
    def _on_event(self, event: dict):
        """Handle events with throttling."""
        try:
            # Basic threat intel enrichment
            self._enrich_with_ti(event)

            # Quick AI detection
            detection_result = self.detection_engine.detect(event)
            
            # Risk scoring
            risk_result = self.risk_scorer.calculate_risk_score(event, detection_result)
            
            event["ai_detection"] = detection_result
            event["risk_result"] = risk_result
            
            # Add to training data
            self._training_events.append(event)
            
            # Batch database writes
            import time
            current_time = time.time()
            
            self._pending_events.append(event)
            
            # Write to DB periodically
            if current_time - self._last_db_write > self._db_write_interval:
                for e in self._pending_events[-20:]:  # Only recent events
                    self.database.store_event(e)
                self._pending_events.clear()
                self._last_db_write = current_time
            
            # Alert only for significant risks
            risk_level = risk_result.get("risk_level", "INFO")
            # Alert on MEDIUM and above so 60-79 scores trigger alerts
            if risk_level in ["MEDIUM", "HIGH", "CRITICAL"]:
                alert = self.alert_system.create_alert(event, risk_result)
                if alert:
                    self.database.store_alert(alert.to_dict())
                    
                    # AUTO-RESPONSE: Automatically handle HIGH/CRITICAL threats
                    if self.auto_response.config.get("enabled", False):
                        if risk_level in ["HIGH", "CRITICAL"]:
                            # Evaluate what action to take
                            proposed_action = self.auto_response.evaluate_response(event, risk_result)
                            if proposed_action:
                                # Execute immediately (no confirmation for auto mode)
                                if not self.auto_response.config.get("require_confirmation", True):
                                    result = self.auto_response.execute_action(proposed_action)
                                    self.logger.info(f"Auto-response executed: {result.get('message', '')}")
                                    # Auto-resolve the alert after taking action
                                    if result.get("success"):
                                        self.alert_system.resolve_alert(
                                            alert.id, 
                                            notes=f"Auto-resolved: {result.get('message', 'Action taken')}"
                                        )
                    
        except Exception as e:
            logger.debug(f"Event processing error: {e}")
    
    def _on_alert(self, alert: dict):
        """Handle alerts."""
        self.logger.alert(
            alert.get("id", ""),
            alert.get("risk_score", 0),
            alert.get("risk_level", "INFO"),
            str(alert.get("risk_factors", [])[:2])
        )
    
    def start(self):
        """Start EDR system."""
        if self._running:
            return
        
        self._running = True
        self.agent.start()
        self.alert_system.start()
        self.detection_engine.load_model("models/edr_model.joblib")
        self.logger.info("EDR System started")
    
    def stop(self):
        """Stop EDR system."""
        if not self._running:
            return
        
        self._running = False
        self.agent.stop()
        self.alert_system.stop()
        
        if self.detection_engine.is_trained:
            self.detection_engine.save_model("models/edr_model.joblib")
        
        self.logger.info("EDR System stopped")
    
    def is_running(self) -> bool:
        """Check if running."""
        return self._running
    
    def get_statistics(self) -> dict:
        """Get statistics."""
        try:
            agent_status = self.agent.get_status()
            return {
                "total_events": agent_status.get("statistics", {}).get("total_events", 0),
                "suspicious_events": agent_status.get("statistics", {}).get("suspicious_events", 0),
                "alerts": self.alert_system.stats.get("total_alerts", 0),
                "processes": len(self.agent.process_monitor.known_pids),
                "uptime": agent_status.get("uptime")
            }
        except:
            return {"total_events": 0, "suspicious_events": 0, "alerts": 0, "processes": 0}
    
    def get_system_stats(self) -> dict:
        """Get system stats."""
        return self.agent.process_monitor.get_system_stats()
    
    def get_network_stats(self) -> dict:
        """Get network stats."""
        return self.agent.network_monitor.get_network_stats()
    
    def get_processes(self) -> List[dict]:
        """Get processes."""
        processes = self.agent.get_all_processes()
        for proc in processes[:100]:
            proc["analysis"] = self.agent.process_monitor.check_suspicious(proc)
        return processes
    
    def get_connections(self) -> List[dict]:
        """Get connections."""
        return self.agent.get_all_connections()
    
    def get_alerts(self, status: Optional[str] = None, risk_level: Optional[str] = None, limit: int = 100) -> List[dict]:
        """Get alerts."""
        return self.alert_system.get_alerts(status=status, risk_level=risk_level, limit=limit)
    
    def get_recent_events(self, count: int = 100) -> List[dict]:
        """Get recent events."""
        return self.agent.get_recent_events(count)
    
    def get_file_events(self) -> List[dict]:
        """Get file events."""
        return list(self.agent.file_monitor.file_history)
    
    def get_recent_detections(self) -> List[dict]:
        """Get AI detections."""
        return list(self.detection_engine.detection_history)
    
    def get_model_stats(self) -> dict:
        """Get model stats."""
        return self.detection_engine.get_model_stats()
    
    def get_quarantined_files(self) -> List[dict]:
        """Get quarantined files."""
        return self.auto_response.get_quarantined_files()
    
    def acknowledge_alert(self, alert_id: str, notes: str = "") -> bool:
        """Acknowledge alert."""
        return self.alert_system.acknowledge_alert(alert_id, notes)
    
    def resolve_alert(self, alert_id: str, notes: str = "") -> bool:
        """Resolve alert."""
        return self.alert_system.resolve_alert(alert_id, notes)
    
    def mark_false_positive(self, alert_id: str, notes: str = "") -> bool:
        """Mark false positive."""
        result = self.alert_system.mark_false_positive(alert_id, notes)
        if result:
            self.detection_engine.update_feedback(alert_id, is_true_positive=False)
        return result
    
    def scan_directory(self, directory: str) -> List[dict]:
        """Scan directory."""
        return self.agent.file_monitor.scan_directory(directory)
    
    def train_model(self) -> dict:
        """Train model."""
        events = list(self._training_events)
        return self.detection_engine.train(events)
    
    def save_model(self):
        """Save model."""
        self.detection_engine.save_model("models/edr_model.joblib")
    
    def load_model(self) -> bool:
        """Load model."""
        return self.detection_engine.load_model("models/edr_model.joblib")
    
    def generate_report(self, format: str = "html") -> str:
        """Generate report with live and database data."""
        # Get data from database
        db_events = self.database.get_events(limit=500)
        alerts = self.database.get_alerts(limit=200)
        stats = self.get_statistics()
        
        # Get live events from agent (not yet in database)
        live_events = self.agent.get_recent_events(200)
        
        # Generate report with both sources
        report = self.reporter.generate_summary_report(
            events=db_events,
            alerts=alerts,
            system_stats=stats,
            live_events=live_events
        )
        
        if format == "html":
            return self.reporter.export_html(report)
        elif format == "json":
            return self.reporter.export_json(report)
        return self.reporter.export_text(report)
    
    def update_settings(self, settings: dict):
        """Update settings."""
        if "auto_response" in settings:
            self.auto_response.config["enabled"] = settings["auto_response"]
            # When auto-response is enabled, disable confirmation requirement for full automation
            self.auto_response.config["require_confirmation"] = not settings["auto_response"]
        if "sound_alerts" in settings:
            self.alert_system.config["enable_sound"] = settings["sound_alerts"]
        if "popup_timeout_ms" in settings:
            self.alert_system.config["popup_timeout_ms"] = settings["popup_timeout_ms"]
        if "popup_sticky" in settings:
            self.alert_system.config["popup_sticky"] = settings["popup_sticky"]
        self._save_user_settings()

    def _save_user_settings(self):
        """Persist user settings to disk."""
        try:
            self.settings_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "auto_response": self.auto_response.config.get("enabled", True),
                "sound_alerts": self.alert_system.config.get("enable_sound", True),
                "popup_timeout_ms": self.alert_system.config.get("popup_timeout_ms", 6000),
                "popup_sticky": self.alert_system.config.get("popup_sticky", False),
            }
            with open(self.settings_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            self.logger.info("User settings saved")
        except Exception as e:
            self.logger.warning(f"Could not save settings: {e}")

    def get_settings(self) -> dict:
        """Return current runtime settings for the UI."""
        return {
            "auto_response": self.auto_response.config.get("enabled", True),
            "sound_alerts": self.alert_system.config.get("enable_sound", True),
            "popup_timeout_ms": self.alert_system.config.get("popup_timeout_ms", 6000),
            "popup_sticky": self.alert_system.config.get("popup_sticky", False),
        }

    def _load_user_settings(self):
        """Load persisted user settings from disk."""
        try:
            self.settings_path.parent.mkdir(parents=True, exist_ok=True)
            if self.settings_path.exists():
                with open(self.settings_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if "auto_response" in data:
                    self.auto_response.config["enabled"] = data["auto_response"]
                if "sound_alerts" in data:
                    self.alert_system.config["enable_sound"] = data["sound_alerts"]
                if "popup_timeout_ms" in data:
                    self.alert_system.config["popup_timeout_ms"] = data["popup_timeout_ms"]
                if "popup_sticky" in data:
                    self.alert_system.config["popup_sticky"] = data["popup_sticky"]
                self.logger.info("User settings loaded")
        except Exception as e:
            self.logger.warning(f"Could not load settings: {e}")

    def _enrich_with_ti(self, event: dict):
        """Add simple TI-derived risk factors."""
        data = event.get("data", {})
        risk_factors = event.get("analysis", {}).get("risk_factors", []) if event.get("analysis") else []

        # Network TI
        rip = data.get("remote_ip")
        if rip and rip in self.ti_bad_ips:
            risk_factors.append(f"Known bad IP: {rip}")
        # Domain TI (if present)
        domain = data.get("remote_hostname") or data.get("domain")
        if domain and domain in self.ti_bad_domains:
            risk_factors.append(f"Known bad domain: {domain}")
        # File hash TI (if present)
        fh = data.get("md5_hash") or data.get("sha256")
        if fh and fh in self.ti_bad_hashes:
            risk_factors.append("Known malicious file hash")

        # De-duplicate
        risk_factors = list(dict.fromkeys(risk_factors))

        # Attach back
        if "analysis" not in event or not isinstance(event["analysis"], dict):
            event["analysis"] = {}
        event["analysis"]["risk_factors"] = risk_factors

    def generate_demo_events(self, count: int = 3):
        """Generate synthetic high-risk events for demo/testing."""
        demo_events = []
        now = datetime.now().isoformat()

        # Suspicious process
        demo_events.append({
            "type": "process_created",
            "data": {
                "pid": 99999,
                "name": "mimikatz.exe",
                "cpu_percent": 0.1,
                "memory_percent": 0.1,
                "num_threads": 5,
                "connections": 2,
                "cmdline": "mimikatz.exe privilege::debug sekurlsa::logonpasswords",
                "parent_name": "cmd.exe"
            },
            "analysis": {
                "risk_factors": ["Known suspicious process pattern: mimikatz"]
            },
            "timestamp": now
        })

        # Suspicious network
        demo_events.append({
            "type": "network_connection",
            "data": {
                "pid": 12345,
                "process_name": "powershell.exe",
                "remote_ip": "1.2.3.4",
                "remote_port": 4444,
                "local_port": 51515,
                "status": "ESTABLISHED",
            },
            "analysis": {
                "risk_factors": ["Suspicious port: 4444", "Shell external connection"]
            },
            "timestamp": now
        })

        # Suspicious file
        demo_events.append({
            "type": "file_created",
            "data": {
                "path": "C:\\\\Users\\\\Public\\\\Downloads\\\\payload.exe",
                "name": "payload.exe",
                "extension": ".exe",
                "size_bytes": 1024 * 1024 * 2,  # 2MB
            },
            "analysis": {
                "risk_factors": ["Suspicious file extension: .exe", "Suspicious location: downloads"]
            },
            "timestamp": now
        })

        for ev in demo_events[:count]:
            self._on_event(ev)
    
    def cleanup_database(self, days: int = 30) -> dict:
        """Cleanup database."""
        return self.database.cleanup_old_data(days)
    
    def export_data(self, filepath: str):
        """Export data."""
        import json
        data = {
            "events": self.database.get_events(limit=5000),
            "alerts": self.database.get_alerts(limit=500),
            "exported_at": datetime.now().isoformat()
        }
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2, default=str)
