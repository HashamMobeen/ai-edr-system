"""
Risk Scorer - Calculates comprehensive risk scores for events
"""
import numpy as np
from typing import Dict, List, Any, Optional
from datetime import datetime
import logging
from utils.mitre import tag_mitre

logger = logging.getLogger(__name__)


class RiskScorer:
    """
    Calculates comprehensive risk scores combining multiple factors.
    Uses weighted scoring with contextual adjustments.
    """
    
    def __init__(self):
        # Risk thresholds
        self.thresholds = {
            "low": 30,
            "medium": 60,
            "high": 80,
            "critical": 95
        }
        
        # Weight factors for different risk components
        self.weights = {
            "rule_based": 0.3,      # Initial rule-based analysis
            "ai_detection": 0.35,   # AI model detection
            "behavioral": 0.2,      # Behavioral patterns
            "contextual": 0.15      # Context and history
        }
        
        # Historical context
        self.recent_scores: List[float] = []
        self.alert_history: List[dict] = []
        self.process_history: Dict[str, List[float]] = {}
    
    def calculate_risk_score(self, event: dict, ai_result: Optional[dict] = None) -> dict:
        """
        Calculate comprehensive risk score for an event.
        Combines rule-based analysis, AI detection, and behavioral factors.
        """
        scores = {}
        
        # 1. Rule-based score (from initial analysis)
        analysis = event.get('analysis', {})
        scores['rule_based'] = analysis.get('risk_score', 0)
        
        # 2. AI detection score
        if ai_result:
            if ai_result.get('is_anomaly'):
                scores['ai_detection'] = ai_result.get('confidence', 50)
            else:
                scores['ai_detection'] = max(0, 30 - ai_result.get('confidence', 0) / 2)
        else:
            scores['ai_detection'] = 0
        
        # 3. Behavioral score
        scores['behavioral'] = self._calculate_behavioral_score(event)
        
        # 4. Contextual score
        scores['contextual'] = self._calculate_contextual_score(event)
        
        # Calculate weighted final score
        final_score = sum(
            scores[key] * self.weights[key]
            for key in scores
        )

        # Minimum floors based on AI anomaly confidence to avoid under-scaling
        if ai_result and ai_result.get("is_anomaly"):
            conf = ai_result.get("confidence", 0)
            if conf >= 80 and final_score < 80:
                final_score = 80  # High anomaly confidence → HIGH
            elif conf >= 50 and final_score < 60:
                final_score = 60  # Medium anomaly confidence → MEDIUM
        
        # Adjust score based on severity modifiers
        final_score = self._apply_severity_modifiers(event, final_score)
        
        # Ensure score is within bounds
        final_score = max(0, min(100, final_score))
        
        # Determine risk level
        risk_level = self._get_risk_level(final_score)
        
        # MITRE tagging based on risk factors
        mitre_tags = tag_mitre(analysis.get('risk_factors', []))

        result = {
            "final_score": round(final_score, 2),
            "risk_level": risk_level,
            "component_scores": scores,
            "weights": self.weights,
            "risk_factors": analysis.get('risk_factors', []),
            "mitre_tags": mitre_tags,
            "timestamp": datetime.now().isoformat()
        }
        
        # Update history
        self.recent_scores.append(final_score)
        if len(self.recent_scores) > 1000:
            self.recent_scores = self.recent_scores[-500:]
        
        return result
    
    def _calculate_behavioral_score(self, event: dict) -> float:
        """Calculate score based on behavioral patterns."""
        score = 0
        data = event.get('data', {})
        event_type = event.get('type', '')
        
        if 'process' in event_type:
            # Process behavioral indicators
            cpu = data.get('cpu_percent', 0)
            memory = data.get('memory_percent', 0)
            threads = data.get('num_threads', 0)
            connections = data.get('connections', 0)
            
            # High resource usage
            if cpu > 90:
                score += 15
            elif cpu > 70:
                score += 8
            
            if memory > 80:
                score += 10
            elif memory > 50:
                score += 5
            
            # Many threads (potential injection)
            if threads > 100:
                score += 10
            
            # Many network connections
            if connections > 30:
                score += 15
            elif connections > 10:
                score += 8
            
            # Track process history
            name = data.get('name', '')
            if name:
                if name not in self.process_history:
                    self.process_history[name] = []
                self.process_history[name].append(cpu)
                
                # Sudden CPU spike detection
                if len(self.process_history[name]) > 5:
                    recent = self.process_history[name][-5:]
                    if recent[-1] > np.mean(recent[:-1]) * 2:
                        score += 10
        
        elif 'network' in event_type:
            # Network behavioral indicators
            remote_port = data.get('remote_port', 0)
            status = data.get('status', '')
            
            # Suspicious ports
            if remote_port in [4444, 5555, 6666, 1337, 31337]:
                score += 30
            
            # High ports
            if remote_port and remote_port > 49151:
                score += 5
            
            # Active connections from shells
            process_name = data.get('process_name', '').lower()
            if process_name in ['cmd.exe', 'powershell.exe'] and status == 'ESTABLISHED':
                score += 20
        
        elif 'file' in event_type:
            # File behavioral indicators
            extension = data.get('extension', '').lower()
            path = data.get('path', '').lower()
            
            # Dangerous extensions
            if extension in ['.exe', '.dll', '.ps1', '.bat']:
                score += 15
            
            # Suspicious locations
            if 'temp' in path or 'startup' in path:
                score += 10
            
            # Ransomware indicators
            if extension in ['.encrypted', '.locked', '.crypto']:
                score += 40
        
        return min(score, 100)
    
    def _calculate_contextual_score(self, event: dict) -> float:
        """Calculate score based on context and history."""
        score = 0
        
        # Check recent alert frequency
        recent_alerts = len([s for s in self.recent_scores[-20:] if s > self.thresholds["medium"]])
        if recent_alerts > 5:
            score += 15  # Elevated baseline during active threats
        
        # Time-based factors (off-hours activity)
        hour = datetime.now().hour
        if hour < 6 or hour > 22:
            score += 10  # Slightly higher score for off-hours activity
        
        # Repeated suspicious behavior
        data = event.get('data', {})
        name = data.get('name', '') or data.get('process_name', '')
        if name:
            recent_process_scores = self.process_history.get(name, [])
            if len(recent_process_scores) > 3 and np.mean(recent_process_scores[-3:]) > 50:
                score += 15  # Process has been consistently suspicious
        
        return min(score, 100)
    
    def _apply_severity_modifiers(self, event: dict, score: float) -> float:
        """Apply severity modifiers based on specific conditions."""
        analysis = event.get('analysis', {})
        risk_factors = analysis.get('risk_factors', [])
        
        # Critical indicators that boost score
        for factor in risk_factors:
            factor_lower = factor.lower()
            
            if 'mimikatz' in factor_lower or 'credential' in factor_lower:
                score *= 1.5
            elif 'encoded' in factor_lower or 'obfuscated' in factor_lower:
                score *= 1.3
            elif 'reverse shell' in factor_lower:
                score *= 1.5
            elif 'ransomware' in factor_lower:
                score *= 2.0
        
        return score
    
    def _get_risk_level(self, score: float) -> str:
        """Determine risk level from score."""
        if score >= self.thresholds["critical"]:
            return "CRITICAL"
        elif score >= self.thresholds["high"]:
            return "HIGH"
        elif score >= self.thresholds["medium"]:
            return "MEDIUM"
        elif score >= self.thresholds["low"]:
            return "LOW"
        else:
            return "INFO"
    
    def get_risk_color(self, risk_level: str) -> str:
        """Get color associated with risk level."""
        colors = {
            "CRITICAL": "#FF0000",
            "HIGH": "#FF6600",
            "MEDIUM": "#FFCC00",
            "LOW": "#00CC00",
            "INFO": "#0099FF"
        }
        return colors.get(risk_level, "#808080")
    
    def get_risk_summary(self) -> dict:
        """Get summary of recent risk scores."""
        if not self.recent_scores:
            return {
                "average": 0,
                "max": 0,
                "min": 0,
                "critical_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "low_count": 0
            }
        
        return {
            "average": round(np.mean(self.recent_scores), 2),
            "max": round(max(self.recent_scores), 2),
            "min": round(min(self.recent_scores), 2),
            "critical_count": len([s for s in self.recent_scores if s >= self.thresholds["critical"]]),
            "high_count": len([s for s in self.recent_scores if self.thresholds["high"] <= s < self.thresholds["critical"]]),
            "medium_count": len([s for s in self.recent_scores if self.thresholds["medium"] <= s < self.thresholds["high"]]),
            "low_count": len([s for s in self.recent_scores if self.thresholds["low"] <= s < self.thresholds["medium"]])
        }
    
    def adjust_weights(self, new_weights: dict):
        """Adjust component weights based on feedback."""
        for key in new_weights:
            if key in self.weights:
                self.weights[key] = new_weights[key]
        
        # Normalize weights to sum to 1
        total = sum(self.weights.values())
        self.weights = {k: v/total for k, v in self.weights.items()}
        
        logger.info(f"Weights adjusted: {self.weights}")

