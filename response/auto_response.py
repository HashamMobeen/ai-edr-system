"""
Automated Response - Automated threat response actions
"""
import os
import psutil
import subprocess
import shutil
from datetime import datetime
from typing import Dict, List, Any, Optional, Callable
from pathlib import Path
import logging
import json

logger = logging.getLogger(__name__)


class AutomatedResponse:
    """
    Handles automated responses to detected threats.
    Supports process termination, file quarantine, and network blocking.
    """
    
    def __init__(self, quarantine_dir: str = None):
        self.quarantine_dir = Path(quarantine_dir or "quarantine")
        self.quarantine_dir.mkdir(exist_ok=True)
        
        # Response configuration
        self.config = {
            "enabled": True,
            "auto_kill_threshold": 70,       # Risk score to auto-kill process (HIGH+)
            "auto_quarantine_threshold": 70, # Risk score to auto-quarantine file (HIGH+)
            "auto_block_threshold": 80,      # Risk score to block network
            "require_confirmation": True,    # Require user confirmation for actions
            "dry_run": False                 # Log actions without executing
        }
        
        # Action history
        self.action_history: List[dict] = []
        
        # Whitelisted items (never take action on these)
        self.whitelist = {
            "processes": ["System", "svchost.exe", "csrss.exe", "lsass.exe", 
                         "services.exe", "winlogon.exe", "explorer.exe"],
            "paths": ["C:\\Windows\\System32", "C:\\Windows\\SysWOW64"]
        }
        
        # Pending actions requiring confirmation
        self.pending_actions: Dict[str, dict] = {}
        self.action_counter = 0
    
    def _generate_action_id(self) -> str:
        """Generate unique action ID."""
        self.action_counter += 1
        return f"ACTION-{datetime.now().strftime('%Y%m%d%H%M%S')}-{self.action_counter:04d}"
    
    def _is_whitelisted(self, item_type: str, value: str) -> bool:
        """Check if an item is whitelisted."""
        if item_type == "process":
            return value.lower() in [p.lower() for p in self.whitelist["processes"]]
        elif item_type == "path":
            value_lower = value.lower()
            return any(wp.lower() in value_lower for wp in self.whitelist["paths"])
        return False
    
    def _log_action(self, action: dict):
        """Log an action to history."""
        self.action_history.append(action)
        if len(self.action_history) > 500:
            self.action_history = self.action_history[-250:]
    
    def evaluate_response(self, event: dict, risk_result: dict) -> Optional[dict]:
        """
        Evaluate what response action should be taken.
        Returns proposed action or None.
        """
        if not self.config["enabled"]:
            return None
        
        risk_score = risk_result.get("final_score", 0)
        event_type = event.get("type", "")
        data = event.get("data", {})
        
        proposed_action = None
        
        # Process events
        if "process" in event_type and risk_score >= self.config["auto_kill_threshold"]:
            process_name = data.get("name", "")
            pid = data.get("pid")
            
            if not self._is_whitelisted("process", process_name):
                proposed_action = {
                    "type": "kill_process",
                    "target": {
                        "name": process_name,
                        "pid": pid
                    },
                    "risk_score": risk_score,
                    "reason": f"High risk process detected (score: {risk_score})"
                }
        
        # File events
        elif "file" in event_type and risk_score >= self.config["auto_quarantine_threshold"]:
            filepath = data.get("path", "")
            
            if filepath and not self._is_whitelisted("path", filepath):
                proposed_action = {
                    "type": "quarantine_file",
                    "target": {
                        "path": filepath
                    },
                    "risk_score": risk_score,
                    "reason": f"High risk file detected (score: {risk_score})"
                }
        
        # Network events (usually requires more caution)
        elif "network" in event_type and risk_score >= self.config["auto_block_threshold"]:
            remote_ip = data.get("remote_ip")
            remote_port = data.get("remote_port")
            
            proposed_action = {
                "type": "block_connection",
                "target": {
                    "ip": remote_ip,
                    "port": remote_port
                },
                "risk_score": risk_score,
                "reason": f"High risk network connection (score: {risk_score})"
            }
        
        if proposed_action:
            action_id = self._generate_action_id()
            proposed_action["id"] = action_id
            proposed_action["timestamp"] = datetime.now().isoformat()
            proposed_action["status"] = "pending" if self.config["require_confirmation"] else "approved"
            
            if self.config["require_confirmation"]:
                self.pending_actions[action_id] = proposed_action
            
            return proposed_action
        
        return None
    
    def execute_action(self, action: dict) -> dict:
        """Execute a response action."""
        action_type = action.get("type")
        result = {
            "action_id": action.get("id"),
            "type": action_type,
            "success": False,
            "message": "",
            "timestamp": datetime.now().isoformat()
        }
        
        if self.config["dry_run"]:
            result["success"] = True
            result["message"] = f"DRY RUN: Would execute {action_type}"
            logger.info(result["message"])
            self._log_action({**action, "result": result})
            return result
        
        try:
            if action_type == "kill_process":
                result = self._kill_process(action, result)
            elif action_type == "quarantine_file":
                result = self._quarantine_file(action, result)
            elif action_type == "block_connection":
                result = self._block_connection(action, result)
            else:
                result["message"] = f"Unknown action type: {action_type}"
                
        except Exception as e:
            result["message"] = f"Error executing action: {str(e)}"
            logger.error(result["message"])
        
        # Remove from pending
        action_id = action.get("id")
        if action_id in self.pending_actions:
            del self.pending_actions[action_id]
        
        # Log action
        self._log_action({**action, "result": result})
        
        return result
    
    def _kill_process(self, action: dict, result: dict) -> dict:
        """Kill a malicious process."""
        target = action.get("target", {})
        pid = target.get("pid")
        name = target.get("name", "")
        
        if not pid:
            result["message"] = "No PID provided"
            return result
        
        # Double-check whitelist
        if self._is_whitelisted("process", name):
            result["message"] = f"Process {name} is whitelisted"
            return result
        
        try:
            proc = psutil.Process(pid)
            proc_name = proc.name()
            
            # Terminate process
            proc.terminate()
            
            # Wait for termination
            try:
                proc.wait(timeout=3)
            except psutil.TimeoutExpired:
                proc.kill()
            
            result["success"] = True
            result["message"] = f"Successfully terminated process {proc_name} (PID: {pid})"
            logger.warning(result["message"])
            
        except psutil.NoSuchProcess:
            result["message"] = f"Process {pid} no longer exists"
            result["success"] = True  # Process is gone, goal achieved
        except psutil.AccessDenied:
            result["message"] = f"Access denied when trying to kill process {pid}"
        except Exception as e:
            result["message"] = f"Failed to kill process: {str(e)}"
        
        return result
    
    def _quarantine_file(self, action: dict, result: dict) -> dict:
        """Move a malicious file to quarantine."""
        target = action.get("target", {})
        filepath = target.get("path")
        
        if not filepath or not os.path.exists(filepath):
            result["message"] = f"File not found: {filepath}"
            return result
        
        # Double-check whitelist
        if self._is_whitelisted("path", filepath):
            result["message"] = f"File path is whitelisted: {filepath}"
            return result
        
        try:
            # Create quarantine entry
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = os.path.basename(filepath)
            quarantine_name = f"{timestamp}_{filename}.quarantined"
            quarantine_path = self.quarantine_dir / quarantine_name
            
            # Move file to quarantine
            shutil.move(filepath, quarantine_path)
            
            # Create metadata file
            metadata = {
                "original_path": filepath,
                "quarantine_time": datetime.now().isoformat(),
                "action_id": action.get("id"),
                "risk_score": action.get("risk_score"),
                "reason": action.get("reason")
            }
            
            metadata_path = self.quarantine_dir / f"{quarantine_name}.json"
            with open(metadata_path, 'w') as f:
                json.dump(metadata, f, indent=2)
            
            result["success"] = True
            result["message"] = f"File quarantined: {filepath} -> {quarantine_path}"
            logger.warning(result["message"])
            
        except PermissionError:
            result["message"] = f"Permission denied when quarantining: {filepath}"
        except Exception as e:
            result["message"] = f"Failed to quarantine file: {str(e)}"
        
        return result
    
    def _block_connection(self, action: dict, result: dict) -> dict:
        """Block a malicious network connection (Windows Firewall)."""
        target = action.get("target", {})
        ip = target.get("ip")
        port = target.get("port")
        
        if not ip:
            result["message"] = "No IP address provided"
            return result
        
        try:
            # Create Windows Firewall rule
            rule_name = f"EDR_Block_{ip}_{datetime.now().strftime('%Y%m%d%H%M%S')}"
            
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}",
                "dir=out",
                "action=block",
                f"remoteip={ip}"
            ]
            
            if port:
                cmd.append(f"remoteport={port}")
            
            # Execute command (requires admin)
            subprocess.run(cmd, check=True, capture_output=True)
            
            result["success"] = True
            result["message"] = f"Blocked connection to {ip}:{port} (Rule: {rule_name})"
            logger.warning(result["message"])
            
        except subprocess.CalledProcessError as e:
            result["message"] = f"Failed to create firewall rule: {e.stderr.decode() if e.stderr else str(e)}"
        except Exception as e:
            result["message"] = f"Failed to block connection: {str(e)}"
        
        return result
    
    def approve_action(self, action_id: str) -> Optional[dict]:
        """Approve and execute a pending action."""
        if action_id not in self.pending_actions:
            return None
        
        action = self.pending_actions[action_id]
        action["status"] = "approved"
        return self.execute_action(action)
    
    def reject_action(self, action_id: str, reason: str = "") -> bool:
        """Reject a pending action."""
        if action_id not in self.pending_actions:
            return False
        
        action = self.pending_actions[action_id]
        action["status"] = "rejected"
        action["rejection_reason"] = reason
        self._log_action(action)
        del self.pending_actions[action_id]
        return True
    
    def get_pending_actions(self) -> List[dict]:
        """Get all pending actions."""
        return list(self.pending_actions.values())
    
    def get_action_history(self, limit: int = 50) -> List[dict]:
        """Get recent action history."""
        return self.action_history[-limit:]
    
    def restore_file(self, quarantine_name: str, restore_path: Optional[str] = None) -> dict:
        """Restore a file from quarantine."""
        result = {"success": False, "message": ""}
        
        quarantine_path = self.quarantine_dir / quarantine_name
        metadata_path = self.quarantine_dir / f"{quarantine_name}.json"
        
        if not quarantine_path.exists():
            result["message"] = f"Quarantined file not found: {quarantine_name}"
            return result
        
        try:
            # Load metadata for original path
            if metadata_path.exists():
                with open(metadata_path, 'r') as f:
                    metadata = json.load(f)
                original_path = metadata.get("original_path")
            else:
                original_path = None
            
            # Determine restore path
            restore_to = restore_path or original_path
            if not restore_to:
                result["message"] = "No restore path available"
                return result
            
            # Restore file
            shutil.move(str(quarantine_path), restore_to)
            
            # Remove metadata
            if metadata_path.exists():
                os.remove(metadata_path)
            
            result["success"] = True
            result["message"] = f"File restored to: {restore_to}"
            logger.info(result["message"])
            
        except Exception as e:
            result["message"] = f"Failed to restore file: {str(e)}"
        
        return result
    
    def get_quarantined_files(self) -> List[dict]:
        """Get list of quarantined files."""
        files = []
        
        for f in self.quarantine_dir.glob("*.quarantined"):
            metadata_path = self.quarantine_dir / f"{f.name}.json"
            
            file_info = {
                "name": f.name,
                "size": f.stat().st_size,
                "quarantine_time": datetime.fromtimestamp(f.stat().st_mtime).isoformat()
            }
            
            if metadata_path.exists():
                with open(metadata_path, 'r') as mf:
                    metadata = json.load(mf)
                file_info.update(metadata)
            
            files.append(file_info)
        
        return files
    
    def update_config(self, new_config: dict):
        """Update response configuration."""
        self.config.update(new_config)
        logger.info(f"Response config updated: {self.config}")
    
    def add_to_whitelist(self, item_type: str, value: str):
        """Add item to whitelist."""
        if item_type in self.whitelist:
            if value not in self.whitelist[item_type]:
                self.whitelist[item_type].append(value)
                logger.info(f"Added to whitelist: {item_type} - {value}")
    
    def remove_from_whitelist(self, item_type: str, value: str):
        """Remove item from whitelist."""
        if item_type in self.whitelist and value in self.whitelist[item_type]:
            self.whitelist[item_type].remove(value)
            logger.info(f"Removed from whitelist: {item_type} - {value}")

