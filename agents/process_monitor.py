"""
Process Monitor - Optimized for performance
"""
import psutil
import time
import threading
from datetime import datetime
from typing import Dict, List, Optional, Callable
import logging

logger = logging.getLogger(__name__)


class ProcessMonitor:
    """
    Monitors system processes for suspicious activity.
    Optimized for low CPU usage.
    """
    
    def __init__(self, callback: Optional[Callable] = None):
        self.callback = callback
        self.running = False
        self.thread = None
        self.known_pids: set = set()
        self.process_cache: Dict[int, dict] = {}
        self.cache_time = 0
        self.cache_ttl = 3  # Cache TTL in seconds
        self.process_history: List[dict] = []
        
        # Pre-compile suspicious patterns for faster matching
        self.suspicious_patterns = frozenset([
            "mimikatz", "psexec", "nc.exe", "netcat", "powershell -enc",
            "cmd.exe /c", "wscript", "cscript", "mshta", "regsvr32"
        ])
        
        # System stats cache
        self._system_stats_cache = None
        self._system_stats_time = 0
    
    def get_process_info(self, proc: psutil.Process) -> Optional[dict]:
        """Extract process info with minimal system calls."""
        try:
            # Use oneshot for efficiency
            with proc.oneshot():
                name = proc.name()
                pid = proc.pid
                
                # Get basic info first (fast)
                info = {
                    "pid": pid,
                    "name": name,
                    "status": proc.status(),
                    "timestamp": datetime.now().isoformat(),
                }
                
                # Get memory/cpu (slightly slower)
                try:
                    info["cpu_percent"] = proc.cpu_percent(interval=0)
                    info["memory_percent"] = round(proc.memory_percent(), 2)
                    info["memory_mb"] = round(proc.memory_info().rss / (1024 * 1024), 2)
                    info["num_threads"] = proc.num_threads()
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    info["cpu_percent"] = 0
                    info["memory_percent"] = 0
                    info["memory_mb"] = 0
                    info["num_threads"] = 0
                
                # Get optional info (can fail)
                try:
                    info["exe"] = proc.exe()
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    info["exe"] = "Unknown"
                
                try:
                    info["cmdline"] = " ".join(proc.cmdline())[:200]  # Limit length
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    info["cmdline"] = ""
                
                try:
                    parent = proc.parent()
                    info["parent_name"] = parent.name() if parent else "None"
                    info["parent_pid"] = parent.pid if parent else 0
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    info["parent_name"] = "Unknown"
                    info["parent_pid"] = 0
                
                # Skip network connections (expensive) - only count if needed
                info["connections"] = 0
                
                try:
                    info["username"] = proc.username()
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    info["username"] = "Unknown"
                
                info["create_time"] = datetime.fromtimestamp(proc.create_time()).isoformat()
                
                return info
                
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None
    
    def get_all_processes(self) -> List[dict]:
        """Get all processes with caching."""
        current_time = time.time()
        
        # Return cache if still valid
        if current_time - self.cache_time < self.cache_ttl and self.process_cache:
            return list(self.process_cache.values())
        
        processes = []
        new_cache = {}
        
        # Use process_iter with attrs for efficiency
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                pid = proc.info['pid']
                
                # Reuse cached info if process still exists
                if pid in self.process_cache:
                    cached = self.process_cache[pid]
                    # Just update CPU (lightweight)
                    try:
                        cached["cpu_percent"] = proc.cpu_percent(interval=0)
                    except:
                        pass
                    new_cache[pid] = cached
                    processes.append(cached)
                else:
                    info = self.get_process_info(proc)
                    if info:
                        new_cache[pid] = info
                        processes.append(info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        self.process_cache = new_cache
        self.cache_time = current_time
        return processes
    
    def check_suspicious(self, process_info: dict) -> dict:
        """Fast suspicious process check."""
        risk_factors = []
        risk_score = 0
        
        name_lower = process_info.get("name", "").lower()
        cmdline_lower = process_info.get("cmdline", "").lower()
        
        # Fast pattern matching
        for pattern in self.suspicious_patterns:
            if pattern in name_lower or pattern in cmdline_lower:
                risk_factors.append(f"Suspicious pattern: {pattern}")
                risk_score += 40
                break  # One match is enough
        
        # Quick checks
        cpu = process_info.get("cpu_percent", 0)
        if cpu > 80:
            risk_factors.append(f"High CPU: {cpu}%")
            risk_score += 15
        
        mem = process_info.get("memory_percent", 0)
        if mem > 50:
            risk_factors.append(f"High memory: {mem}%")
            risk_score += 10
        
        # Encoded PowerShell check
        if "powershell" in name_lower and ("-enc" in cmdline_lower or "-e " in cmdline_lower):
            risk_factors.append("Encoded PowerShell")
            risk_score += 35
        
        # Temp directory check
        exe_lower = process_info.get("exe", "").lower()
        if "temp" in exe_lower or "tmp" in exe_lower:
            risk_factors.append("Running from temp")
            risk_score += 25
        
        return {
            "is_suspicious": risk_score >= 30,
            "risk_score": min(risk_score, 100),
            "risk_factors": risk_factors,
            "process_info": process_info
        }
    
    def _monitor_loop(self):
        """Optimized monitoring loop."""
        # Initialize known PIDs
        self.known_pids = {p.pid for p in psutil.process_iter(['pid'])}
        
        while self.running:
            try:
                current_pids = set()
                new_processes = []
                
                # Fast iteration
                for proc in psutil.process_iter(['pid', 'name']):
                    try:
                        pid = proc.info['pid']
                        current_pids.add(pid)
                        
                        if pid not in self.known_pids:
                            info = self.get_process_info(proc)
                            if info:
                                new_processes.append(info)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                
                # Update known PIDs
                self.known_pids = current_pids
                
                # Process new processes (limit batch size)
                for proc_info in new_processes[:10]:
                    analysis = self.check_suspicious(proc_info)
                    
                    event = {
                        "type": "process_created",
                        "data": proc_info,
                        "analysis": analysis,
                        "timestamp": datetime.now().isoformat()
                    }
                    
                    # Only store suspicious or limit history
                    if analysis["is_suspicious"] or len(self.process_history) < 100:
                        self.process_history.append(event)
                    
                    if len(self.process_history) > 500:
                        self.process_history = self.process_history[-250:]
                    
                    if self.callback:
                        self.callback(event)
                
                # Sleep longer to reduce CPU usage
                time.sleep(3)
                
            except Exception as e:
                logger.error(f"Process monitor error: {e}")
                time.sleep(3)
    
    def start(self):
        """Start the process monitor."""
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
            self.thread.start()
            logger.info("Process monitor started")
    
    def stop(self):
        """Stop the process monitor."""
        self.running = False
        if self.thread:
            self.thread.join(timeout=2)
        logger.info("Process monitor stopped")
    
    def get_system_stats(self) -> dict:
        """Get system stats with caching."""
        current_time = time.time()
        
        # Return cache if fresh (2 second TTL)
        if current_time - self._system_stats_time < 2 and self._system_stats_cache:
            return self._system_stats_cache
        
        try:
            mem = psutil.virtual_memory()
            self._system_stats_cache = {
                "cpu_percent": psutil.cpu_percent(interval=0),
                "memory_percent": mem.percent,
                "memory_available_gb": round(mem.available / (1024**3), 2),
                "memory_total_gb": round(mem.total / (1024**3), 2),
                "process_count": len(self.known_pids) or len(list(psutil.pids())),
                "timestamp": datetime.now().isoformat()
            }
            self._system_stats_time = current_time
        except Exception:
            self._system_stats_cache = {
                "cpu_percent": 0, "memory_percent": 0,
                "memory_available_gb": 0, "memory_total_gb": 0,
                "process_count": 0, "timestamp": datetime.now().isoformat()
            }
        
        return self._system_stats_cache
