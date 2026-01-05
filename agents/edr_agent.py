"""
EDR Agent - Optimized main agent
"""
import threading
import time
import queue
from datetime import datetime
from typing import Optional, Callable, List
from collections import deque
import logging

from .process_monitor import ProcessMonitor
from .network_monitor import NetworkMonitor
from .file_monitor import FileMonitor

logger = logging.getLogger(__name__)


class EDRAgent:
    """
    Main EDR Agent - optimized for low resource usage.
    """
    
    def __init__(self, callback: Optional[Callable] = None, watched_paths: List[str] = None):
        self.callback = callback
        self.running = False
        self.event_queue = queue.Queue(maxsize=500)  # Limit queue size
        
        # Initialize monitors
        self.process_monitor = ProcessMonitor(callback=self._handle_event)
        self.network_monitor = NetworkMonitor(callback=self._handle_event)
        self.file_monitor = FileMonitor(callback=self._handle_event, watched_paths=watched_paths or [])
        
        # Use deque for efficient memory management
        self.all_events: deque = deque(maxlen=500)
        self.suspicious_events: deque = deque(maxlen=200)
        
        # Statistics
        self.stats = {
            "total_events": 0,
            "process_events": 0,
            "network_events": 0,
            "file_events": 0,
            "suspicious_events": 0,
            "start_time": None
        }
        
        self.processor_thread = None
        self._event_batch: List[dict] = []
        self._batch_time = time.time()
    
    def _handle_event(self, event: dict):
        """Handle incoming events with throttling."""
        try:
            self.event_queue.put_nowait(event)
        except queue.Full:
            # Drop events if queue is full
            pass
    
    def _process_events(self):
        """Process events with batching."""
        while self.running:
            try:
                # Process in batches
                events_to_process = []
                
                # Collect events for up to 100ms
                deadline = time.time() + 0.1
                while time.time() < deadline:
                    try:
                        event = self.event_queue.get(timeout=0.05)
                        events_to_process.append(event)
                        if len(events_to_process) >= 10:  # Max batch size
                            break
                    except queue.Empty:
                        break
                
                # Process collected events
                for event in events_to_process:
                    self.stats["total_events"] += 1
                    
                    event_type = event.get("type", "")
                    if "process" in event_type:
                        self.stats["process_events"] += 1
                    elif "network" in event_type:
                        self.stats["network_events"] += 1
                    elif "file" in event_type:
                        self.stats["file_events"] += 1
                    
                    # Check if suspicious
                    analysis = event.get("analysis", {})
                    if analysis.get("is_suspicious"):
                        self.stats["suspicious_events"] += 1
                        self.suspicious_events.append(event)
                    
                    self.all_events.append(event)
                    
                    if self.callback:
                        self.callback(event)
                
                # Small sleep if no events
                if not events_to_process:
                    time.sleep(0.1)
                    
            except Exception as e:
                logger.error(f"Event processing error: {e}")
                time.sleep(0.5)
    
    def start(self):
        """Start the EDR agent."""
        if self.running:
            return
        
        self.running = True
        self.stats["start_time"] = datetime.now().isoformat()
        
        # Start processor thread
        self.processor_thread = threading.Thread(target=self._process_events, daemon=True)
        self.processor_thread.start()
        
        # Start monitors
        self.process_monitor.start()
        self.network_monitor.start()
        self.file_monitor.start()
        
        logger.info("EDR Agent started")
    
    def stop(self):
        """Stop the EDR agent."""
        self.running = False
        
        self.process_monitor.stop()
        self.network_monitor.stop()
        self.file_monitor.stop()
        
        if self.processor_thread:
            self.processor_thread.join(timeout=2)
        
        logger.info("EDR Agent stopped")
    
    def get_status(self) -> dict:
        """Get agent status."""
        uptime = None
        if self.stats["start_time"]:
            try:
                start = datetime.fromisoformat(self.stats["start_time"])
                uptime = str(datetime.now() - start).split('.')[0]
            except:
                pass
        
        return {
            "running": self.running,
            "start_time": self.stats["start_time"],
            "uptime": uptime,
            "statistics": self.stats.copy(),
            "queue_size": self.event_queue.qsize()
        }
    
    def get_system_overview(self) -> dict:
        """Get system overview."""
        return {
            "system": self.process_monitor.get_system_stats(),
            "network": self.network_monitor.get_network_stats(),
            "agent": self.get_status()
        }
    
    def get_all_processes(self) -> List[dict]:
        """Get all processes."""
        return self.process_monitor.get_all_processes()
    
    def get_all_connections(self) -> List[dict]:
        """Get all connections."""
        return self.network_monitor.get_all_connections()
    
    def get_suspicious_events(self) -> List[dict]:
        """Get suspicious events."""
        return list(self.suspicious_events)
    
    def get_recent_events(self, count: int = 100) -> List[dict]:
        """Get recent events."""
        return list(self.all_events)[-count:]
    
    def clear_events(self):
        """Clear events."""
        self.all_events.clear()
        self.suspicious_events.clear()
        self.stats["total_events"] = 0
        self.stats["process_events"] = 0
        self.stats["network_events"] = 0
        self.stats["file_events"] = 0
        self.stats["suspicious_events"] = 0
