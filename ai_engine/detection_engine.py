"""
AI Detection Engine - Optimized for performance
"""
import numpy as np
from typing import List, Dict, Optional
from datetime import datetime
import joblib
import logging
from pathlib import Path
from collections import deque

from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)


class AIDetectionEngine:
    """
    AI-powered detection engine - optimized version.
    Uses lazy loading and caching for better performance.
    """
    
    def __init__(self, model_type: str = "isolation_forest", model_path: Optional[str] = None):
        self.model_type = model_type
        self.model = None
        self.scaler = StandardScaler()
        self.is_trained = False
        self.model_path = model_path
        
        # Lazy initialization - don't create model until needed
        self._model_initialized = False
        
        # Use deque for efficient history management
        self.detection_history: deque = deque(maxlen=200)
        self.true_positives = 0
        self.false_positives = 0
        self.total_detections = 0
        
        # Feature cache
        self._feature_cache: Dict[str, np.ndarray] = {}
        self._cache_max_size = 100
    
    def _initialize_model(self):
        """Lazy model initialization."""
        if self._model_initialized:
            return
        
        if self.model_type == "isolation_forest":
            self.model = IsolationForest(
                n_estimators=50,  # Reduced from 100
                contamination=0.1,
                max_samples=256,  # Limit samples for speed
                random_state=42,
                n_jobs=1  # Single thread to avoid overhead
            )
        elif self.model_type == "random_forest":
            self.model = RandomForestClassifier(
                n_estimators=50,
                max_depth=8,
                random_state=42,
                n_jobs=1
            )
        else:
            self.model = IsolationForest(
                n_estimators=50,
                contamination=0.1,
                random_state=42
            )
        
        self._model_initialized = True
    
    def _extract_features_fast(self, event: dict) -> np.ndarray:
        """Fast feature extraction with minimal processing."""
        data = event.get('data', {})
        analysis = event.get('analysis', {})
        
        # Extract only essential features
        features = [
            float(data.get('cpu_percent', 0) or 0),
            float(data.get('memory_percent', 0) or 0),
            float(data.get('num_threads', 0) or 0),
            float(data.get('connections', 0) or 0),
            float(data.get('local_port', 0) or 0),
            float(data.get('remote_port', 0) or 0),
            float(data.get('size_bytes', 0) or 0) / 1024,  # Normalize
            float(analysis.get('risk_score', 0) or 0),
            float(len(analysis.get('risk_factors', [])))
        ]
        
        return np.array(features, dtype=np.float32)
    
    def train(self, events: List[dict], labels: Optional[List[int]] = None) -> dict:
        """Train model on events."""
        if not events or len(events) < 20:
            return {"success": False, "error": "Need at least 20 events"}
        
        self._initialize_model()
        
        # Extract features
        X = np.array([self._extract_features_fast(e) for e in events[:500]])  # Limit training data
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        
        if X.shape[0] < 20:
            return {"success": False, "error": "Not enough valid samples"}
        
        try:
            # Fit scaler and model
            X_scaled = self.scaler.fit_transform(X)
            
            if self.model_type == "random_forest" and labels is not None:
                self.model.fit(X_scaled, labels[:len(X_scaled)])
            else:
                self.model.fit(X_scaled)
            
            self.is_trained = True
            logger.info(f"Model trained with {len(X)} samples")
            
            return {"success": True, "samples": len(X), "model_type": self.model_type}
            
        except Exception as e:
            logger.error(f"Training failed: {e}")
            return {"success": False, "error": str(e)}
    
    def detect(self, event: dict) -> dict:
        """Fast anomaly detection."""
        self.total_detections += 1
        
        # Use rule-based detection if model not trained
        if not self.is_trained:
            analysis = event.get('analysis', {})
            risk_score = analysis.get('risk_score', 0)
            
            result = {
                "event_type": event.get('type', 'unknown'),
                "is_anomaly": risk_score >= 30,
                "confidence": min(risk_score, 100),
                "model_used": "rule_based",
                "timestamp": datetime.now().isoformat()
            }
            self.detection_history.append(result)
            return result
        
        # ML-based detection
        try:
            X = self._extract_features_fast(event).reshape(1, -1)
            X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
            X_scaled = self.scaler.transform(X)
            
            if self.model_type == "isolation_forest":
                score = self.model.score_samples(X_scaled)[0]
                prediction = self.model.predict(X_scaled)[0]
                is_anomaly = prediction == -1
                confidence = min(abs(score) * 100, 100)
            else:
                prediction = self.model.predict(X_scaled)[0]
                is_anomaly = prediction == 1
                confidence = 70 if is_anomaly else 30
            
            result = {
                "event_type": event.get('type', 'unknown'),
                "is_anomaly": is_anomaly,
                "confidence": round(confidence, 1),
                "model_used": self.model_type,
                "timestamp": datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.debug(f"Detection error: {e}")
            result = {
                "event_type": event.get('type', 'unknown'),
                "is_anomaly": False,
                "confidence": 0,
                "model_used": "error",
                "timestamp": datetime.now().isoformat()
            }
        
        self.detection_history.append(result)
        return result
    
    def get_model_stats(self) -> dict:
        """Get model statistics."""
        precision = 0
        if self.true_positives + self.false_positives > 0:
            precision = self.true_positives / (self.true_positives + self.false_positives)
        
        return {
            "model_type": self.model_type,
            "is_trained": self.is_trained,
            "total_detections": self.total_detections,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "precision": round(precision, 4),
            "recent_detections": len(self.detection_history)
        }
    
    def update_feedback(self, event_id: str, is_true_positive: bool):
        """Update feedback counters."""
        if is_true_positive:
            self.true_positives += 1
        else:
            self.false_positives += 1
    
    def save_model(self, path: Optional[str] = None):
        """Save model to disk."""
        save_path = path or self.model_path or "models/edr_model.joblib"
        Path(save_path).parent.mkdir(parents=True, exist_ok=True)
        
        model_data = {
            "model": self.model,
            "scaler": self.scaler,
            "model_type": self.model_type,
            "is_trained": self.is_trained
        }
        
        joblib.dump(model_data, save_path)
        logger.info(f"Model saved to {save_path}")
    
    def load_model(self, path: Optional[str] = None) -> bool:
        """Load model from disk."""
        load_path = path or self.model_path or "models/edr_model.joblib"
        
        try:
            model_data = joblib.load(load_path)
            self.model = model_data["model"]
            self.scaler = model_data["scaler"]
            self.model_type = model_data["model_type"]
            self.is_trained = model_data["is_trained"]
            self._model_initialized = True
            logger.info(f"Model loaded from {load_path}")
            return True
        except FileNotFoundError:
            logger.info(f"Model file not found: {load_path}")
            return False
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False
    
    def auto_train(self, events: List[dict]):
        """Auto-train on normal events."""
        if len(events) < 50:
            return
        
        # Filter low-risk events for training
        normal_events = [e for e in events if e.get('analysis', {}).get('risk_score', 0) < 25]
        
        if len(normal_events) >= 30:
            result = self.train(normal_events)
            if result["success"]:
                self.save_model()
