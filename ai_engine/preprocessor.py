"""
Data Preprocessor - Cleans and prepares data for AI analysis
"""
import numpy as np
import pandas as pd
from typing import List, Dict, Any, Optional
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class DataPreprocessor:
    """
    Preprocesses endpoint data for machine learning analysis.
    Handles data cleaning, normalization, and transformation.
    """
    
    def __init__(self):
        self.scaler_params = {}
        self.encoders = {}
        self.feature_columns = []
    
    def preprocess_process_data(self, processes: List[dict]) -> pd.DataFrame:
        """Preprocess process data for analysis."""
        if not processes:
            return pd.DataFrame()
        
        df = pd.DataFrame(processes)
        
        # Select relevant columns
        relevant_cols = [
            'pid', 'name', 'cpu_percent', 'memory_percent', 'memory_mb',
            'num_threads', 'connections', 'parent_name'
        ]
        
        # Only keep columns that exist
        available_cols = [col for col in relevant_cols if col in df.columns]
        df = df[available_cols].copy()
        
        # Handle missing values
        numeric_cols = ['cpu_percent', 'memory_percent', 'memory_mb', 'num_threads', 'connections']
        for col in numeric_cols:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
        
        # Encode categorical columns
        if 'name' in df.columns:
            df['name_encoded'] = df['name'].apply(lambda x: hash(str(x).lower()) % 10000)
        
        if 'parent_name' in df.columns:
            df['parent_encoded'] = df['parent_name'].apply(lambda x: hash(str(x).lower()) % 10000)
        
        return df
    
    def preprocess_network_data(self, connections: List[dict]) -> pd.DataFrame:
        """Preprocess network data for analysis."""
        if not connections:
            return pd.DataFrame()
        
        df = pd.DataFrame(connections)
        
        # Select relevant columns
        relevant_cols = [
            'pid', 'process_name', 'local_port', 'remote_port',
            'status', 'family', 'type'
        ]
        
        available_cols = [col for col in relevant_cols if col in df.columns]
        df = df[available_cols].copy()
        
        # Handle port values
        for col in ['local_port', 'remote_port']:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
        
        # Encode categorical columns
        if 'status' in df.columns:
            status_map = {
                'ESTABLISHED': 1, 'LISTEN': 2, 'TIME_WAIT': 3,
                'CLOSE_WAIT': 4, 'SYN_SENT': 5, 'SYN_RECV': 6,
                'FIN_WAIT1': 7, 'FIN_WAIT2': 8, 'CLOSING': 9, 'NONE': 0
            }
            df['status_encoded'] = df['status'].map(status_map).fillna(0)
        
        if 'process_name' in df.columns:
            df['process_encoded'] = df['process_name'].apply(lambda x: hash(str(x).lower()) % 10000)
        
        return df
    
    def preprocess_event(self, event: dict) -> dict:
        """Preprocess a single event for real-time analysis."""
        processed = {
            'timestamp': datetime.now().isoformat(),
            'event_type': event.get('type', 'unknown')
        }
        
        data = event.get('data', {})
        
        # Extract numeric features
        numeric_fields = [
            'cpu_percent', 'memory_percent', 'memory_mb', 'num_threads',
            'connections', 'local_port', 'remote_port', 'size_bytes'
        ]
        
        for field in numeric_fields:
            if field in data:
                try:
                    processed[field] = float(data[field]) if data[field] is not None else 0
                except (ValueError, TypeError):
                    processed[field] = 0
        
        # Extract and encode categorical features
        categorical_fields = ['name', 'process_name', 'status', 'extension']
        for field in categorical_fields:
            if field in data:
                processed[f'{field}_encoded'] = hash(str(data[field]).lower()) % 10000
        
        # Extract risk information
        analysis = event.get('analysis', {})
        processed['initial_risk_score'] = analysis.get('risk_score', 0)
        processed['risk_factor_count'] = len(analysis.get('risk_factors', []))
        
        return processed
    
    def create_feature_vector(self, processed_event: dict) -> np.ndarray:
        """Create a feature vector from processed event data."""
        # Define feature order
        feature_names = [
            'cpu_percent', 'memory_percent', 'memory_mb', 'num_threads',
            'connections', 'local_port', 'remote_port', 'size_bytes',
            'name_encoded', 'process_name_encoded', 'status_encoded',
            'extension_encoded', 'initial_risk_score', 'risk_factor_count'
        ]
        
        vector = []
        for feature in feature_names:
            vector.append(processed_event.get(feature, 0))
        
        return np.array(vector, dtype=np.float32)
    
    def normalize_features(self, features: np.ndarray, fit: bool = False) -> np.ndarray:
        """Normalize feature values using min-max scaling."""
        if features.ndim == 1:
            features = features.reshape(1, -1)
        
        if fit or not self.scaler_params:
            # Calculate scaling parameters
            self.scaler_params['min'] = np.min(features, axis=0)
            self.scaler_params['max'] = np.max(features, axis=0)
            self.scaler_params['range'] = self.scaler_params['max'] - self.scaler_params['min']
            # Avoid division by zero
            self.scaler_params['range'][self.scaler_params['range'] == 0] = 1
        
        # Apply normalization
        normalized = (features - self.scaler_params['min']) / self.scaler_params['range']
        return np.clip(normalized, 0, 1)
    
    def batch_preprocess(self, events: List[dict]) -> np.ndarray:
        """Preprocess a batch of events."""
        if not events:
            return np.array([])
        
        processed_events = [self.preprocess_event(event) for event in events]
        vectors = np.array([self.create_feature_vector(pe) for pe in processed_events])
        
        return self.normalize_features(vectors, fit=True)
    
    def get_statistics(self, data: pd.DataFrame) -> dict:
        """Calculate statistics from preprocessed data."""
        if data.empty:
            return {}
        
        stats = {}
        numeric_cols = data.select_dtypes(include=[np.number]).columns
        
        for col in numeric_cols:
            stats[col] = {
                'mean': float(data[col].mean()),
                'std': float(data[col].std()),
                'min': float(data[col].min()),
                'max': float(data[col].max()),
                'median': float(data[col].median())
            }
        
        return stats

