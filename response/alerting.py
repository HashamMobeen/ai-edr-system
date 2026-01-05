"""
Alerting System - Generates and manages security alerts
"""
import threading
import queue
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Callable
import logging
import json
import winsound

logger = logging.getLogger(__name__)


class Alert:
    """Represents a security alert."""
    
    def __init__(self, alert_id: str, event: dict, risk_result: dict):
        self.id = alert_id
        self.event = event
        self.risk_result = risk_result
        self.timestamp = datetime.now()
        self.status = "new"  # new, acknowledged, resolved, false_positive
        self.notes: List[str] = []
        self.assigned_to: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "event_type": self.event.get("type", "unknown"),
            "risk_score": self.risk_result.get("final_score", 0),
            "risk_level": self.risk_result.get("risk_level", "UNKNOWN"),
            "risk_factors": self.risk_result.get("risk_factors", []),
            "timestamp": self.timestamp.isoformat(),
            "status": self.status,
            "notes": self.notes,
            "assigned_to": self.assigned_to,
            "event_data": self.event.get("data", {})
        }


class AlertSystem:
    """
    Manages security alerts, notifications, and alert lifecycle.
    """
    
    def __init__(self, callback: Optional[Callable] = None):
        self.callback = callback
        self.alerts: Dict[str, Alert] = {}
        self.alert_queue = queue.Queue()
        self.running = False
        self.thread = None
        
        # Alert configuration
        self.config = {
            "enable_sound": True,
            "enable_popup": True,
            "cooldown_seconds": 60,
            "max_alerts": 1000,
            "severity_filter": "LOW",  # Minimum severity to alert
            "webhook_url": None,       # Optional webhook for alert forwarding
        }
        
        # Cooldown tracking
        self.last_alert_time: Dict[str, datetime] = {}
        
        # Statistics
        self.stats = {
            "total_alerts": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "acknowledged": 0,
            "resolved": 0,
            "false_positives": 0
        }
        
        # Alert counter for IDs
        self.alert_counter = 0
    
    def _generate_alert_id(self) -> str:
        """Generate unique alert ID."""
        self.alert_counter += 1
        return f"ALERT-{datetime.now().strftime('%Y%m%d')}-{self.alert_counter:05d}"
    
    def _should_alert(self, event: dict, risk_result: dict) -> bool:
        """Determine if an alert should be generated."""
        risk_level = risk_result.get("risk_level", "INFO")
        
        # Check severity filter
        severity_order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        filter_idx = severity_order.index(self.config["severity_filter"])
        current_idx = severity_order.index(risk_level) if risk_level in severity_order else 0
        
        if current_idx < filter_idx:
            return False
        
        # Check cooldown
        event_key = self._get_event_key(event)
        last_time = self.last_alert_time.get(event_key)
        
        if last_time:
            cooldown = timedelta(seconds=self.config["cooldown_seconds"])
            if datetime.now() - last_time < cooldown:
                return False
        
        return True
    
    def _get_event_key(self, event: dict) -> str:
        """Generate a key for deduplication."""
        data = event.get("data", {})
        event_type = event.get("type", "")
        
        if "process" in event_type:
            return f"process:{data.get('name', '')}:{data.get('cmdline', '')[:50]}"
        elif "network" in event_type:
            return f"network:{data.get('remote_ip', '')}:{data.get('remote_port', '')}"
        elif "file" in event_type:
            return f"file:{data.get('path', '')}"
        else:
            return f"unknown:{hash(str(data))}"
    
    def create_alert(self, event: dict, risk_result: dict) -> Optional[Alert]:
        """Create a new alert from an event."""
        if not self._should_alert(event, risk_result):
            return None
        
        alert_id = self._generate_alert_id()
        alert = Alert(alert_id, event, risk_result)
        
        # Store alert
        self.alerts[alert_id] = alert
        
        # Update cooldown
        event_key = self._get_event_key(event)
        self.last_alert_time[event_key] = datetime.now()
        
        # Update statistics
        self.stats["total_alerts"] += 1
        risk_level = risk_result.get("risk_level", "LOW").lower()
        if risk_level in self.stats:
            self.stats[risk_level] += 1
        
        # Limit stored alerts
        if len(self.alerts) > self.config["max_alerts"]:
            oldest = sorted(self.alerts.keys())[0]
            del self.alerts[oldest]
        
        # Queue for processing
        self.alert_queue.put(alert)
        
        return alert
    
    def _process_alerts(self):
        """Process alerts from the queue."""
        while self.running:
            try:
                alert = self.alert_queue.get(timeout=1)
                
                # Play sound for high severity
                if self.config["enable_sound"]:
                    risk_level = alert.risk_result.get("risk_level", "")
                    if risk_level in ["HIGH", "CRITICAL"]:
                        try:
                            winsound.Beep(1000, 200)  # Frequency, Duration
                        except:
                            pass
                
                # Send to callback
                if self.callback:
                    self.callback(alert.to_dict())
                
                # Forward to webhook if configured
                try:
                    import requests
                    if self.config.get("webhook_url"):
                        requests.post(self.config["webhook_url"], json=alert.to_dict(), timeout=2)
                except Exception:
                    pass

                logger.info(f"Alert created: {alert.id} - {alert.risk_result.get('risk_level')}")
                
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Error processing alert: {e}")
    
    def start(self):
        """Start the alert processing system."""
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._process_alerts, daemon=True)
            self.thread.start()
            logger.info("Alert system started")
    
    def stop(self):
        """Stop the alert processing system."""
        self.running = False
        if self.thread:
            self.thread.join(timeout=2)
        logger.info("Alert system stopped")
    
    def acknowledge_alert(self, alert_id: str, notes: str = "") -> bool:
        """Acknowledge an alert."""
        if alert_id in self.alerts:
            self.alerts[alert_id].status = "acknowledged"
            if notes:
                self.alerts[alert_id].notes.append(f"[ACK] {notes}")
            self.stats["acknowledged"] += 1
            return True
        return False
    
    def resolve_alert(self, alert_id: str, notes: str = "") -> bool:
        """Resolve an alert."""
        if alert_id in self.alerts:
            self.alerts[alert_id].status = "resolved"
            if notes:
                self.alerts[alert_id].notes.append(f"[RESOLVED] {notes}")
            self.stats["resolved"] += 1
            return True
        return False
    
    def mark_false_positive(self, alert_id: str, notes: str = "") -> bool:
        """Mark an alert as false positive."""
        if alert_id in self.alerts:
            self.alerts[alert_id].status = "false_positive"
            if notes:
                self.alerts[alert_id].notes.append(f"[FP] {notes}")
            self.stats["false_positives"] += 1
            return True
        return False
    
    def get_alerts(self, status: Optional[str] = None, 
                   risk_level: Optional[str] = None,
                   limit: int = 100) -> List[dict]:
        """Get alerts with optional filtering."""
        alerts = list(self.alerts.values())
        
        if status:
            alerts = [a for a in alerts if a.status == status]
        
        if risk_level:
            alerts = [a for a in alerts if a.risk_result.get("risk_level") == risk_level]
        
        # Sort by timestamp (newest first)
        alerts.sort(key=lambda a: a.timestamp, reverse=True)
        
        return [a.to_dict() for a in alerts[:limit]]
    
    def get_active_alerts(self) -> List[dict]:
        """Get all active (non-resolved) alerts."""
        return self.get_alerts(status=None, limit=1000)
    
    def get_statistics(self) -> dict:
        """Get alert statistics."""
        return {
            **self.stats,
            "pending": len([a for a in self.alerts.values() if a.status == "new"]),
            "oldest_alert": min(a.timestamp for a in self.alerts.values()).isoformat() if self.alerts else None,
            "newest_alert": max(a.timestamp for a in self.alerts.values()).isoformat() if self.alerts else None
        }
    
    def update_config(self, new_config: dict):
        """Update alert configuration."""
        self.config.update(new_config)
        logger.info(f"Alert config updated: {self.config}")
    
    def export_alerts(self, filepath: str):
        """Export alerts to JSON file."""
        alerts_data = [a.to_dict() for a in self.alerts.values()]
        with open(filepath, 'w') as f:
            json.dump(alerts_data, f, indent=2)
        logger.info(f"Exported {len(alerts_data)} alerts to {filepath}")
    
    def clear_resolved(self):
        """Clear all resolved and false positive alerts."""
        to_remove = [aid for aid, alert in self.alerts.items() 
                    if alert.status in ["resolved", "false_positive"]]
        for aid in to_remove:
            del self.alerts[aid]
        logger.info(f"Cleared {len(to_remove)} resolved alerts")

