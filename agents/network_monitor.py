"""
Network Monitor - Optimized for performance
"""
import psutil
import threading
import time
from datetime import datetime
from typing import Dict, List, Optional, Callable
import logging

logger = logging.getLogger(__name__)


class NetworkMonitor:
    """
    Monitors network connections - optimized version.
    """
    
    def __init__(self, callback: Optional[Callable] = None):
        self.callback = callback
        self.running = False
        self.thread = None
        self.known_connections: set = set()
        self.connection_cache: List[dict] = []
        self.cache_time = 0
        self.cache_ttl = 5  # 5 second cache
        self.connection_history: List[dict] = []
        
        # Pre-defined suspicious ports
        self.suspicious_ports = frozenset([4444, 5555, 6666, 1337, 31337, 8080, 9999, 4443])
        
        # Process name cache
        self._process_name_cache: Dict[int, str] = {}
        
        # Network stats cache
        self._net_stats_cache = None
        self._net_stats_time = 0
    
    def _get_connection_key(self, conn) -> str:
        """Generate a minimal key for connection."""
        local = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
        remote = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else ""
        return f"{conn.pid}:{local}:{remote}"
    
    def _get_process_name(self, pid: int) -> str:
        """Get process name with caching."""
        if pid in self._process_name_cache:
            return self._process_name_cache[pid]
        
        try:
            name = psutil.Process(pid).name()
            self._process_name_cache[pid] = name
            # Limit cache size
            if len(self._process_name_cache) > 500:
                self._process_name_cache.clear()
            return name
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return "Unknown"
    
    def get_connection_info(self, conn, pid: int) -> dict:
        """Extract connection info efficiently."""
        local_addr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A"
        remote_addr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A"
        
        return {
            "pid": pid,
            "process_name": self._get_process_name(pid),
            "local_address": local_addr,
            "local_port": conn.laddr.port if conn.laddr else None,
            "remote_address": remote_addr,
            "remote_ip": conn.raddr.ip if conn.raddr else None,
            "remote_port": conn.raddr.port if conn.raddr else None,
            "status": conn.status,
            "type": "TCP" if conn.type == 1 else "UDP",
            "timestamp": datetime.now().isoformat()
        }
    
    def get_all_connections(self) -> List[dict]:
        """Get connections with caching."""
        current_time = time.time()
        
        if current_time - self.cache_time < self.cache_ttl and self.connection_cache:
            return self.connection_cache
        
        connections = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.pid and conn.pid > 0:
                    info = self.get_connection_info(conn, conn.pid)
                    connections.append(info)
        except (psutil.AccessDenied, OSError):
            pass
        
        self.connection_cache = connections
        self.cache_time = current_time
        return connections
    
    def check_suspicious(self, conn_info: dict) -> dict:
        """Fast suspicious connection check."""
        risk_factors = []
        risk_score = 0
        
        remote_port = conn_info.get("remote_port")
        local_port = conn_info.get("local_port")
        process_name = conn_info.get("process_name", "").lower()
        
        # Check suspicious ports
        if remote_port in self.suspicious_ports:
            risk_factors.append(f"Suspicious port: {remote_port}")
            risk_score += 40
        
        if local_port in self.suspicious_ports:
            risk_factors.append(f"Listening suspicious port: {local_port}")
            risk_score += 35
        
        # Shell with external connection
        if process_name in ["cmd.exe", "powershell.exe"]:
            remote_ip = conn_info.get("remote_ip")
            if remote_ip and remote_ip not in ["127.0.0.1", "::1", None]:
                risk_factors.append(f"Shell external connection")
                risk_score += 30
        
        # High port
        if remote_port and remote_port > 49151:
            risk_score += 5
        
        return {
            "is_suspicious": risk_score >= 30,
            "risk_score": min(risk_score, 100),
            "risk_factors": risk_factors,
            "connection_info": conn_info
        }
    
    def _monitor_loop(self):
        """Optimized monitoring loop."""
        # Initialize known connections
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.pid:
                    self.known_connections.add(self._get_connection_key(conn))
        except (psutil.AccessDenied, OSError):
            pass
        
        while self.running:
            try:
                current_keys = set()
                new_connections = []
                
                try:
                    for conn in psutil.net_connections(kind='inet'):
                        if conn.pid and conn.pid > 0:
                            key = self._get_connection_key(conn)
                            current_keys.add(key)
                            
                            if key not in self.known_connections:
                                info = self.get_connection_info(conn, conn.pid)
                                new_connections.append(info)
                except (psutil.AccessDenied, OSError):
                    pass
                
                self.known_connections = current_keys
                
                # Process new connections (limit batch)
                for conn_info in new_connections[:5]:
                    analysis = self.check_suspicious(conn_info)
                    
                    event = {
                        "type": "network_connection",
                        "data": conn_info,
                        "analysis": analysis,
                        "timestamp": datetime.now().isoformat()
                    }
                    
                    if analysis["is_suspicious"] or len(self.connection_history) < 50:
                        self.connection_history.append(event)
                    
                    if len(self.connection_history) > 200:
                        self.connection_history = self.connection_history[-100:]
                    
                    if self.callback:
                        self.callback(event)
                
                # Longer sleep interval
                time.sleep(5)
                
            except Exception as e:
                logger.error(f"Network monitor error: {e}")
                time.sleep(5)
    
    def start(self):
        """Start the network monitor."""
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
            self.thread.start()
            logger.info("Network monitor started")
    
    def stop(self):
        """Stop the network monitor."""
        self.running = False
        if self.thread:
            self.thread.join(timeout=2)
        logger.info("Network monitor stopped")
    
    def get_network_stats(self) -> dict:
        """Get network stats with caching."""
        current_time = time.time()
        
        if current_time - self._net_stats_time < 3 and self._net_stats_cache:
            return self._net_stats_cache
        
        try:
            net_io = psutil.net_io_counters()
            
            self._net_stats_cache = {
                "bytes_sent": net_io.bytes_sent,
                "bytes_recv": net_io.bytes_recv,
                "bytes_sent_mb": round(net_io.bytes_sent / (1024**2), 2),
                "bytes_recv_mb": round(net_io.bytes_recv / (1024**2), 2),
                "packets_sent": net_io.packets_sent,
                "packets_recv": net_io.packets_recv,
                "total_connections": len(self.known_connections),
                "established": 0,
                "listening": 0,
                "timestamp": datetime.now().isoformat()
            }
            self._net_stats_time = current_time
        except Exception:
            self._net_stats_cache = {
                "bytes_sent_mb": 0, "bytes_recv_mb": 0,
                "total_connections": 0, "timestamp": datetime.now().isoformat()
            }
        
        return self._net_stats_cache
