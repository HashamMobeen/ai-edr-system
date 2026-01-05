"""
Feature Engineering - Creates advanced features for ML models
"""
import numpy as np
import pandas as pd
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)


class FeatureEngineer:
    """
    Creates advanced features from raw endpoint data.
    Implements behavioral analysis and pattern detection.
    """
    
    def __init__(self):
        self.baseline_stats = {}
        self.historical_data = defaultdict(list)
        self.process_tree = {}
        self.time_window = 300  # 5 minutes
    
    def extract_process_features(self, process_data: dict) -> dict:
        """Extract features from process data."""
        features = {}
        
        # Basic features
        features['cpu_usage'] = process_data.get('cpu_percent', 0)
        features['memory_usage'] = process_data.get('memory_percent', 0)
        features['thread_count'] = process_data.get('num_threads', 0)
        features['connection_count'] = process_data.get('connections', 0)
        
        # Process name features
        name = str(process_data.get('name', '')).lower()
        features['name_length'] = len(name)
        features['has_exe_extension'] = 1 if name.endswith('.exe') else 0
        features['name_entropy'] = self._calculate_entropy(name)
        
        # Command line features
        cmdline = str(process_data.get('cmdline', '')).lower()
        features['cmdline_length'] = len(cmdline)
        features['has_encoded_cmd'] = 1 if '-enc' in cmdline or '-encoded' in cmdline else 0
        features['has_hidden_window'] = 1 if '-window hidden' in cmdline else 0
        features['has_bypass'] = 1 if 'bypass' in cmdline else 0
        
        # Parent-child relationship
        parent = str(process_data.get('parent_name', '')).lower()
        features['parent_is_shell'] = 1 if parent in ['cmd.exe', 'powershell.exe'] else 0
        features['parent_is_explorer'] = 1 if parent == 'explorer.exe' else 0
        
        # Execution location
        exe_path = str(process_data.get('exe', '')).lower()
        features['from_temp'] = 1 if 'temp' in exe_path or 'tmp' in exe_path else 0
        features['from_downloads'] = 1 if 'downloads' in exe_path else 0
        features['from_appdata'] = 1 if 'appdata' in exe_path else 0
        features['from_system32'] = 1 if 'system32' in exe_path else 0
        
        return features
    
    def extract_network_features(self, connection_data: dict) -> dict:
        """Extract features from network connection data."""
        features = {}
        
        # Port features
        remote_port = connection_data.get('remote_port', 0) or 0
        local_port = connection_data.get('local_port', 0) or 0
        
        features['remote_port'] = remote_port
        features['local_port'] = local_port
        features['is_well_known_port'] = 1 if remote_port < 1024 else 0
        features['is_high_port'] = 1 if remote_port > 49151 else 0
        features['is_common_port'] = 1 if remote_port in [80, 443, 22, 21, 25, 53, 3389] else 0
        
        # Suspicious port detection
        suspicious_ports = [4444, 5555, 6666, 1337, 31337, 8080, 9999]
        features['is_suspicious_port'] = 1 if remote_port in suspicious_ports else 0
        
        # Status features
        status = connection_data.get('status', '')
        features['is_established'] = 1 if status == 'ESTABLISHED' else 0
        features['is_listening'] = 1 if status == 'LISTEN' else 0
        
        # Process features
        process_name = str(connection_data.get('process_name', '')).lower()
        features['shell_with_network'] = 1 if process_name in ['cmd.exe', 'powershell.exe'] else 0
        
        return features
    
    def extract_file_features(self, file_data: dict) -> dict:
        """Extract features from file event data."""
        features = {}
        
        path = str(file_data.get('path', '')).lower()
        
        # Extension features
        extension = file_data.get('extension', '')
        dangerous_exts = ['.exe', '.dll', '.bat', '.ps1', '.vbs', '.js', '.hta']
        features['is_executable'] = 1 if extension in ['.exe', '.dll'] else 0
        features['is_script'] = 1 if extension in ['.bat', '.ps1', '.vbs', '.js'] else 0
        features['is_dangerous_ext'] = 1 if extension in dangerous_exts else 0
        
        # Location features
        features['in_temp'] = 1 if 'temp' in path else 0
        features['in_startup'] = 1 if 'startup' in path else 0
        features['in_appdata'] = 1 if 'appdata' in path else 0
        features['in_system32'] = 1 if 'system32' in path else 0
        
        # Size features
        size = file_data.get('size_bytes', 0) or 0
        features['size_bytes'] = size
        features['is_large_file'] = 1 if size > 10 * 1024 * 1024 else 0
        features['is_tiny_file'] = 1 if size < 1024 else 0
        
        # Name features
        name = file_data.get('name', '')
        features['name_length'] = len(name)
        features['name_entropy'] = self._calculate_entropy(name)
        features['has_double_ext'] = 1 if name.count('.') > 1 else 0
        
        return features
    
    def extract_behavioral_features(self, events: List[dict], window_seconds: int = 300) -> dict:
        """Extract behavioral features from a window of events."""
        features = {}
        
        if not events:
            return {
                'event_count': 0,
                'process_events': 0,
                'network_events': 0,
                'file_events': 0,
                'suspicious_count': 0,
                'avg_risk_score': 0
            }
        
        # Count events by type
        process_events = [e for e in events if 'process' in e.get('type', '')]
        network_events = [e for e in events if 'network' in e.get('type', '')]
        file_events = [e for e in events if 'file' in e.get('type', '')]
        
        features['event_count'] = len(events)
        features['process_events'] = len(process_events)
        features['network_events'] = len(network_events)
        features['file_events'] = len(file_events)
        
        # Risk analysis
        suspicious = [e for e in events if e.get('analysis', {}).get('is_suspicious')]
        features['suspicious_count'] = len(suspicious)
        features['suspicious_ratio'] = len(suspicious) / len(events) if events else 0
        
        risk_scores = [e.get('analysis', {}).get('risk_score', 0) for e in events]
        features['avg_risk_score'] = np.mean(risk_scores) if risk_scores else 0
        features['max_risk_score'] = max(risk_scores) if risk_scores else 0
        
        # Temporal patterns
        features['events_per_minute'] = len(events) / (window_seconds / 60)
        
        # Unique processes
        unique_processes = set()
        for e in process_events:
            name = e.get('data', {}).get('name')
            if name:
                unique_processes.add(name)
        features['unique_processes'] = len(unique_processes)
        
        # Network diversity
        unique_ports = set()
        unique_ips = set()
        for e in network_events:
            port = e.get('data', {}).get('remote_port')
            ip = e.get('data', {}).get('remote_ip')
            if port:
                unique_ports.add(port)
            if ip:
                unique_ips.add(ip)
        features['unique_remote_ports'] = len(unique_ports)
        features['unique_remote_ips'] = len(unique_ips)
        
        return features
    
    def create_feature_matrix(self, events: List[dict]) -> np.ndarray:
        """Create a feature matrix from a list of events."""
        if not events:
            return np.array([])
        
        feature_vectors = []
        
        for event in events:
            event_type = event.get('type', '')
            data = event.get('data', {})
            
            if 'process' in event_type:
                features = self.extract_process_features(data)
            elif 'network' in event_type:
                features = self.extract_network_features(data)
            elif 'file' in event_type:
                features = self.extract_file_features(data)
            else:
                continue
            
            # Add analysis features
            analysis = event.get('analysis', {})
            features['initial_risk'] = analysis.get('risk_score', 0)
            features['risk_factors'] = len(analysis.get('risk_factors', []))
            
            feature_vectors.append(list(features.values()))
        
        if not feature_vectors:
            return np.array([])
        
        # Pad vectors to same length
        max_len = max(len(v) for v in feature_vectors)
        padded = [v + [0] * (max_len - len(v)) for v in feature_vectors]
        
        return np.array(padded, dtype=np.float32)
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not text:
            return 0.0
        
        # Count character frequencies
        freq = {}
        for char in text:
            freq[char] = freq.get(char, 0) + 1
        
        # Calculate entropy
        length = len(text)
        entropy = 0.0
        for count in freq.values():
            prob = count / length
            entropy -= prob * np.log2(prob)
        
        return entropy
    
    def update_baseline(self, stats: dict):
        """Update baseline statistics for anomaly detection."""
        for key, value in stats.items():
            if key not in self.baseline_stats:
                self.baseline_stats[key] = []
            self.baseline_stats[key].append(value)
            
            # Keep only recent values
            if len(self.baseline_stats[key]) > 1000:
                self.baseline_stats[key] = self.baseline_stats[key][-500:]
    
    def get_deviation_score(self, current_stats: dict) -> float:
        """Calculate how much current stats deviate from baseline."""
        if not self.baseline_stats:
            return 0.0
        
        deviations = []
        for key, value in current_stats.items():
            if key in self.baseline_stats and self.baseline_stats[key]:
                baseline = np.array(self.baseline_stats[key])
                mean = np.mean(baseline)
                std = np.std(baseline)
                
                if std > 0:
                    z_score = abs(value - mean) / std
                    deviations.append(min(z_score, 5))  # Cap at 5 std
        
        return np.mean(deviations) if deviations else 0.0

