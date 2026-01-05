"""
Database - SQLite database for storing EDR data
"""
import sqlite3
import json
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from pathlib import Path
import threading
import logging

logger = logging.getLogger(__name__)


class Database:
    """
    SQLite database handler for EDR system.
    Stores events, alerts, and system statistics.
    """
    
    def __init__(self, db_path: str = "data/edr_database.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self._initialize_database()
    
    def _get_connection(self) -> sqlite3.Connection:
        """Get a database connection."""
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn
    
    def _initialize_database(self):
        """Initialize database tables."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            # Events table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    data TEXT NOT NULL,
                    analysis TEXT,
                    risk_score REAL,
                    risk_level TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    processed INTEGER DEFAULT 0
                )
            ''')
            
            # Alerts table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    event_id INTEGER,
                    risk_score REAL,
                    risk_level TEXT,
                    risk_factors TEXT,
                    status TEXT DEFAULT 'new',
                    notes TEXT,
                    assigned_to TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (event_id) REFERENCES events (id)
                )
            ''')
            
            # Actions table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS actions (
                    id TEXT PRIMARY KEY,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT DEFAULT 'pending',
                    result TEXT,
                    risk_score REAL,
                    reason TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    executed_at DATETIME
                )
            ''')
            
            # System stats table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS system_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cpu_percent REAL,
                    memory_percent REAL,
                    process_count INTEGER,
                    connection_count INTEGER,
                    event_count INTEGER,
                    alert_count INTEGER,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Processes history table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS process_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pid INTEGER,
                    name TEXT,
                    cpu_percent REAL,
                    memory_percent REAL,
                    connections INTEGER,
                    risk_score REAL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create indexes
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_risk ON events (risk_score)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_risk ON alerts (risk_level)')
            
            conn.commit()
            conn.close()
            
            logger.info(f"Database initialized at {self.db_path}")
    
    def store_event(self, event: dict) -> int:
        """Store an event in the database."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            # Prefer final risk_result (with AI + rule-based) over initial analysis
            analysis = event.get('risk_result') or event.get('analysis', {})
            
            cursor.execute('''
                INSERT INTO events (event_type, data, analysis, risk_score, risk_level, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                event.get('type', 'unknown'),
                json.dumps(event.get('data', {})),
                json.dumps(analysis),
                analysis.get('risk_score', analysis.get('final_score', 0)),
                analysis.get('risk_level', 'INFO') if 'risk_level' in analysis else
                self._risk_level_from_score(analysis.get('risk_score', analysis.get('final_score', 0))),
                event.get('timestamp', datetime.now().isoformat())
            ))
            
            event_id = cursor.lastrowid
            conn.commit()
            conn.close()
            
            return event_id

    @staticmethod
    def _risk_level_from_score(score: float) -> str:
        """Derive risk level if not explicitly set."""
        if score is None:
            return "INFO"
        if score >= 95:
            return "CRITICAL"
        if score >= 80:
            return "HIGH"
        if score >= 60:
            return "MEDIUM"
        if score >= 30:
            return "LOW"
        return "INFO"
    
    def store_alert(self, alert: dict) -> bool:
        """Store an alert in the database."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT OR REPLACE INTO alerts 
                (id, risk_score, risk_level, risk_factors, status, notes, assigned_to, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                alert.get('id'),
                alert.get('risk_score', 0),
                alert.get('risk_level', 'INFO'),
                json.dumps(alert.get('risk_factors', [])),
                alert.get('status', 'new'),
                json.dumps(alert.get('notes', [])),
                alert.get('assigned_to'),
                alert.get('timestamp', datetime.now().isoformat()),
                datetime.now().isoformat()
            ))
            
            conn.commit()
            conn.close()
            return True
    
    def store_action(self, action: dict) -> bool:
        """Store a response action in the database."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT OR REPLACE INTO actions 
                (id, action_type, target, status, result, risk_score, reason, created_at, executed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                action.get('id'),
                action.get('type'),
                json.dumps(action.get('target', {})),
                action.get('status', 'pending'),
                json.dumps(action.get('result', {})),
                action.get('risk_score', 0),
                action.get('reason', ''),
                action.get('timestamp', datetime.now().isoformat()),
                action.get('executed_at')
            ))
            
            conn.commit()
            conn.close()
            return True
    
    def store_system_stats(self, stats: dict) -> bool:
        """Store system statistics."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO system_stats 
                (cpu_percent, memory_percent, process_count, connection_count, event_count, alert_count)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                stats.get('cpu_percent', 0),
                stats.get('memory_percent', 0),
                stats.get('process_count', 0),
                stats.get('connection_count', 0),
                stats.get('event_count', 0),
                stats.get('alert_count', 0)
            ))
            
            conn.commit()
            conn.close()
            return True
    
    def get_events(self, limit: int = 100, 
                   event_type: Optional[str] = None,
                   min_risk: Optional[float] = None,
                   since: Optional[datetime] = None) -> List[dict]:
        """Retrieve events from database."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            query = "SELECT * FROM events WHERE 1=1"
            params = []
            
            if event_type:
                query += " AND event_type = ?"
                params.append(event_type)
            
            if min_risk is not None:
                query += " AND risk_score >= ?"
                params.append(min_risk)
            
            if since:
                query += " AND timestamp >= ?"
                params.append(since.isoformat())
            
            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            conn.close()
            
            events = []
            for row in rows:
                events.append({
                    "id": row["id"],
                    "type": row["event_type"],
                    "data": json.loads(row["data"]),
                    "analysis": json.loads(row["analysis"]) if row["analysis"] else {},
                    "risk_score": row["risk_score"],
                    "risk_level": row["risk_level"],
                    "timestamp": row["timestamp"]
                })
            
            return events
    
    def get_alerts(self, limit: int = 100,
                   status: Optional[str] = None,
                   risk_level: Optional[str] = None) -> List[dict]:
        """Retrieve alerts from database."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            query = "SELECT * FROM alerts WHERE 1=1"
            params = []
            
            if status:
                query += " AND status = ?"
                params.append(status)
            
            if risk_level:
                query += " AND risk_level = ?"
                params.append(risk_level)
            
            query += " ORDER BY created_at DESC LIMIT ?"
            params.append(limit)
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            conn.close()
            
            alerts = []
            for row in rows:
                alerts.append({
                    "id": row["id"],
                    "risk_score": row["risk_score"],
                    "risk_level": row["risk_level"],
                    "risk_factors": json.loads(row["risk_factors"]) if row["risk_factors"] else [],
                    "status": row["status"],
                    "notes": json.loads(row["notes"]) if row["notes"] else [],
                    "assigned_to": row["assigned_to"],
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"]
                })
            
            return alerts
    
    def update_alert_status(self, alert_id: str, status: str, notes: str = "") -> bool:
        """Update alert status."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            # Get current notes
            cursor.execute("SELECT notes FROM alerts WHERE id = ?", (alert_id,))
            row = cursor.fetchone()
            
            if row:
                current_notes = json.loads(row["notes"]) if row["notes"] else []
                if notes:
                    current_notes.append(f"[{datetime.now().isoformat()}] {notes}")
                
                cursor.execute('''
                    UPDATE alerts SET status = ?, notes = ?, updated_at = ?
                    WHERE id = ?
                ''', (status, json.dumps(current_notes), datetime.now().isoformat(), alert_id))
                
                conn.commit()
            
            conn.close()
            return row is not None
    
    def get_statistics(self, hours: int = 24) -> dict:
        """Get system statistics for the last N hours."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            since = (datetime.now() - timedelta(hours=hours)).isoformat()
            
            # Event counts
            cursor.execute("""
                SELECT event_type, COUNT(*) as count, AVG(risk_score) as avg_risk
                FROM events WHERE timestamp >= ?
                GROUP BY event_type
            """, (since,))
            event_stats = {row["event_type"]: {"count": row["count"], "avg_risk": row["avg_risk"]} 
                          for row in cursor.fetchall()}
            
            # Alert counts by status
            cursor.execute("""
                SELECT status, COUNT(*) as count
                FROM alerts WHERE created_at >= ?
                GROUP BY status
            """, (since,))
            alert_stats = {row["status"]: row["count"] for row in cursor.fetchall()}
            
            # Alert counts by risk level
            cursor.execute("""
                SELECT risk_level, COUNT(*) as count
                FROM alerts WHERE created_at >= ?
                GROUP BY risk_level
            """, (since,))
            risk_stats = {row["risk_level"]: row["count"] for row in cursor.fetchall()}
            
            # Total events
            cursor.execute("SELECT COUNT(*) as count FROM events WHERE timestamp >= ?", (since,))
            total_events = cursor.fetchone()["count"]
            
            # Suspicious events
            cursor.execute("SELECT COUNT(*) as count FROM events WHERE timestamp >= ? AND risk_score >= 30", (since,))
            suspicious_events = cursor.fetchone()["count"]
            
            conn.close()
            
            return {
                "period_hours": hours,
                "total_events": total_events,
                "suspicious_events": suspicious_events,
                "events_by_type": event_stats,
                "alerts_by_status": alert_stats,
                "alerts_by_risk": risk_stats
            }
    
    def cleanup_old_data(self, days: int = 30):
        """Remove data older than N days."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            cutoff = (datetime.now() - timedelta(days=days)).isoformat()
            
            cursor.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,))
            events_deleted = cursor.rowcount
            
            cursor.execute("DELETE FROM system_stats WHERE timestamp < ?", (cutoff,))
            stats_deleted = cursor.rowcount
            
            cursor.execute("DELETE FROM process_history WHERE timestamp < ?", (cutoff,))
            history_deleted = cursor.rowcount
            
            conn.commit()
            conn.close()
            
            logger.info(f"Cleanup: deleted {events_deleted} events, {stats_deleted} stats, {history_deleted} history records")
            
            return {
                "events_deleted": events_deleted,
                "stats_deleted": stats_deleted,
                "history_deleted": history_deleted
            }
    
    def get_timeline_data(self, hours: int = 24, interval_minutes: int = 60) -> List[dict]:
        """Get timeline data for charts."""
        with self.lock:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            since = (datetime.now() - timedelta(hours=hours)).isoformat()
            
            cursor.execute("""
                SELECT 
                    strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
                    COUNT(*) as event_count,
                    AVG(risk_score) as avg_risk,
                    MAX(risk_score) as max_risk,
                    SUM(CASE WHEN risk_score >= 30 THEN 1 ELSE 0 END) as suspicious_count
                FROM events 
                WHERE timestamp >= ?
                GROUP BY hour
                ORDER BY hour
            """, (since,))
            
            data = [dict(row) for row in cursor.fetchall()]
            conn.close()
            
            return data

