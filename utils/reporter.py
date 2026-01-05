"""
Report Generator - Creates security reports with proper naming and real data
"""
import json
import os
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from pathlib import Path
import logging

logger = logging.getLogger(__name__)


class ReportGenerator:
    """
    Generates security reports from EDR data.
    Supports HTML, JSON, and text formats.
    """
    
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.report_counter = 0
    
    def _generate_filename(self, extension: str) -> str:
        """Generate a proper filename with date, time, and counter."""
        now = datetime.now()
        self.report_counter += 1
        
        # Format: EDR_Report_YYYY-MM-DD_HH-MM-SS_001.html
        filename = f"EDR_Report_{now.strftime('%Y-%m-%d_%H-%M-%S')}_{self.report_counter:03d}.{extension}"
        return filename
    
    def generate_summary_report(self, 
                                events: List[dict],
                                alerts: List[dict],
                                system_stats: dict,
                                live_events: List[dict] = None,
                                period_hours: int = 24) -> dict:
        """Generate a summary report with real data."""
        
        # Combine database events with live events
        all_events = list(events) if events else []
        if live_events:
            # Add live events that aren't in database yet
            existing_timestamps = {e.get("timestamp") for e in all_events}
            for event in live_events:
                if event.get("timestamp") not in existing_timestamps:
                    all_events.append(event)
        
        # Event analysis
        event_counts = {}
        risk_distribution = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        
        for event in all_events:
            event_type = event.get("type", "unknown")
            event_counts[event_type] = event_counts.get(event_type, 0) + 1
            
            # Get risk level from various possible locations
            analysis = event.get("analysis", {})
            risk_result = event.get("risk_result", {})
            
            risk_level = risk_result.get("risk_level") or analysis.get("risk_level", "INFO")
            risk_score = risk_result.get("final_score") or analysis.get("risk_score", 0)
            
            if risk_level in risk_distribution:
                risk_distribution[risk_level] += 1
            elif risk_score >= 80:
                risk_distribution["HIGH"] += 1
            elif risk_score >= 60:
                risk_distribution["MEDIUM"] += 1
            elif risk_score >= 30:
                risk_distribution["LOW"] += 1
            else:
                risk_distribution["INFO"] += 1
        
        # Alert analysis
        alert_statuses = {}
        for alert in (alerts or []):
            status = alert.get("status", "unknown")
            alert_statuses[status] = alert_statuses.get(status, 0) + 1
        
        # Top threats - get events with high risk scores
        def get_risk_score(e):
            analysis = e.get("analysis", {})
            risk_result = e.get("risk_result", {})
            return risk_result.get("final_score") or analysis.get("risk_score", 0)
        
        suspicious_events = [e for e in all_events if get_risk_score(e) >= 30]
        top_threats = sorted(suspicious_events, key=get_risk_score, reverse=True)[:10]
        
        # Recent events for the report
        recent_events = sorted(all_events, key=lambda x: x.get("timestamp", ""), reverse=True)[:20]
        
        report = {
            "report_type": "summary",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "report_id": f"RPT-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "period_hours": period_hours,
            "summary": {
                "total_events": len(all_events),
                "total_alerts": len(alerts) if alerts else 0,
                "suspicious_events": len(suspicious_events),
                "critical_alerts": risk_distribution["CRITICAL"],
                "high_alerts": risk_distribution["HIGH"],
                "medium_alerts": risk_distribution["MEDIUM"],
                "low_alerts": risk_distribution["LOW"]
            },
            "event_distribution": event_counts,
            "risk_distribution": risk_distribution,
            "alert_statuses": alert_statuses,
            "top_threats": [
                {
                    "type": t.get("type", "unknown"),
                    "risk_score": get_risk_score(t),
                    "risk_factors": t.get("analysis", {}).get("risk_factors", []) or 
                                   t.get("risk_result", {}).get("risk_factors", []),
                    "timestamp": t.get("timestamp", "N/A"),
                    "data": {
                        "name": t.get("data", {}).get("name") or t.get("data", {}).get("process_name", "N/A"),
                        "pid": t.get("data", {}).get("pid", "N/A"),
                        "path": t.get("data", {}).get("path") or t.get("data", {}).get("exe", "N/A")
                    }
                }
                for t in top_threats
            ],
            "recent_events": [
                {
                    "type": e.get("type", "unknown"),
                    "timestamp": e.get("timestamp", "N/A"),
                    "risk_score": get_risk_score(e),
                    "summary": self._get_event_summary(e)
                }
                for e in recent_events
            ],
            "system_stats": system_stats
        }
        
        return report
    
    def _get_event_summary(self, event: dict) -> str:
        """Get a human-readable summary of an event."""
        event_type = event.get("type", "")
        data = event.get("data", {})
        
        if "process" in event_type:
            name = data.get("name", "Unknown")
            pid = data.get("pid", "?")
            return f"Process: {name} (PID: {pid})"
        elif "network" in event_type:
            proc = data.get("process_name", "Unknown")
            remote = data.get("remote_address", "N/A")
            return f"{proc} -> {remote}"
        elif "file" in event_type:
            path = data.get("path", "Unknown")
            return f"File: {os.path.basename(path)}"
        else:
            return "Unknown event"
    
    def generate_incident_report(self, 
                                 alert: dict,
                                 related_events: List[dict],
                                 actions_taken: List[dict]) -> dict:
        """Generate an incident report for a specific alert."""
        
        report = {
            "report_type": "incident",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "report_id": f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "incident_id": alert.get("id"),
            "severity": alert.get("risk_level"),
            "risk_score": alert.get("risk_score"),
            "status": alert.get("status"),
            "timeline": {
                "detected": alert.get("timestamp"),
                "reported": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            },
            "description": {
                "event_type": alert.get("event_type"),
                "risk_factors": alert.get("risk_factors", []),
                "affected_entity": alert.get("event_data", {})
            },
            "related_events": [
                {
                    "type": e.get("type"),
                    "timestamp": e.get("timestamp"),
                    "risk_score": e.get("analysis", {}).get("risk_score")
                }
                for e in related_events
            ],
            "response_actions": actions_taken,
            "recommendations": self._generate_recommendations(alert)
        }
        
        return report
    
    def _generate_recommendations(self, alert: dict) -> List[str]:
        """Generate recommendations based on alert type."""
        recommendations = []
        risk_factors = alert.get("risk_factors", [])
        risk_level = alert.get("risk_level", "")
        
        if risk_level == "CRITICAL":
            recommendations.append("Immediately isolate affected endpoint from the network")
            recommendations.append("Conduct forensic analysis of the system")
            recommendations.append("Review all user accounts for unauthorized access")
        
        if risk_level in ["CRITICAL", "HIGH"]:
            recommendations.append("Review and update endpoint security policies")
            recommendations.append("Check for lateral movement indicators on other endpoints")
        
        for factor in risk_factors:
            factor_lower = factor.lower()
            
            if "powershell" in factor_lower or "encoded" in factor_lower:
                recommendations.append("Review PowerShell execution policies and logging")
                recommendations.append("Enable PowerShell Script Block Logging")
            
            if "network" in factor_lower or "connection" in factor_lower:
                recommendations.append("Review firewall rules and network segmentation")
                recommendations.append("Check for data exfiltration indicators")
            
            if "file" in factor_lower or "executable" in factor_lower:
                recommendations.append("Scan file with multiple antivirus engines")
                recommendations.append("Submit suspicious file for sandboxing analysis")
            
            if "credential" in factor_lower or "mimikatz" in factor_lower:
                recommendations.append("Reset affected user credentials immediately")
                recommendations.append("Enable multi-factor authentication")
        
        if not recommendations:
            recommendations.append("Continue monitoring for additional suspicious activity")
            recommendations.append("Review system logs for related events")
        
        return list(dict.fromkeys(recommendations))
    
    def export_html(self, report: dict, filename: Optional[str] = None) -> str:
        """Export report as HTML with proper naming."""
        if not filename:
            filename = self._generate_filename("html")
        
        filepath = self.output_dir / filename
        html = self._generate_html(report)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html)
        
        logger.info(f"HTML report exported to {filepath}")
        return str(filepath)
    
    def _generate_html(self, report: dict) -> str:
        """Generate HTML content for report."""
        report_type = report.get("report_type", "unknown")
        generated_at = report.get("generated_at", "N/A")
        report_id = report.get("report_id", "N/A")
        
        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI-EDR Security Report - {report_id}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: #e8e8e8;
            min-height: 100vh;
            padding: 20px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        .header {{
            background: linear-gradient(90deg, #0f3460 0%, #16213e 100%);
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 20px;
            border-left: 5px solid #e94560;
        }}
        .header h1 {{
            color: #e94560;
            font-size: 2em;
            margin-bottom: 10px;
        }}
        .header p {{
            color: #a8a8a8;
            margin: 5px 0;
        }}
        .header .report-id {{
            color: #00cc66;
            font-family: monospace;
            font-size: 1.1em;
        }}
        .card {{
            background: rgba(15, 52, 96, 0.5);
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 20px;
            border: 1px solid rgba(233, 69, 96, 0.2);
        }}
        .card h2 {{
            color: #e94560;
            margin-bottom: 15px;
            padding-bottom: 10px;
            border-bottom: 1px solid rgba(233, 69, 96, 0.3);
        }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
        }}
        .stat-box {{
            background: rgba(0, 0, 0, 0.3);
            padding: 20px;
            border-radius: 8px;
            text-align: center;
        }}
        .stat-box .value {{
            font-size: 2.5em;
            font-weight: bold;
            color: #e94560;
        }}
        .stat-box .label {{
            color: #a8a8a8;
            margin-top: 5px;
            font-size: 0.9em;
        }}
        .threat-item {{
            background: rgba(0, 0, 0, 0.2);
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 10px;
            border-left: 3px solid #e94560;
        }}
        .risk-critical {{ border-left-color: #ff0000; background: rgba(255,0,0,0.1); }}
        .risk-high {{ border-left-color: #ff6600; background: rgba(255,102,0,0.1); }}
        .risk-medium {{ border-left-color: #ffcc00; background: rgba(255,204,0,0.1); }}
        .risk-low {{ border-left-color: #00cc00; }}
        .tag {{
            display: inline-block;
            padding: 3px 8px;
            border-radius: 3px;
            font-size: 0.8em;
            margin-right: 5px;
        }}
        .tag-critical {{ background: #ff0000; color: white; }}
        .tag-high {{ background: #ff6600; color: white; }}
        .tag-medium {{ background: #ffcc00; color: black; }}
        .tag-low {{ background: #00cc00; color: white; }}
        .tag-info {{ background: #0099ff; color: white; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 10px;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid rgba(255,255,255,0.1);
        }}
        th {{
            background: rgba(233, 69, 96, 0.2);
            color: #e94560;
        }}
        .event-list {{
            max-height: 400px;
            overflow-y: auto;
        }}
        .event-item {{
            padding: 10px;
            border-bottom: 1px solid rgba(255,255,255,0.1);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .event-item:hover {{
            background: rgba(255,255,255,0.05);
        }}
        .footer {{
            text-align: center;
            padding: 20px;
            color: #666;
            border-top: 1px solid rgba(255,255,255,0.1);
            margin-top: 20px;
        }}
        .no-data {{
            text-align: center;
            color: #666;
            padding: 20px;
            font-style: italic;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>AI-EDR Security Report</h1>
            <p class="report-id">Report ID: {report_id}</p>
            <p>Generated: {generated_at}</p>
            <p>Report Type: {report_type.upper()}</p>
        </div>
"""
        
        if report_type == "summary":
            summary = report.get("summary", {})
            html += f"""
        <div class="card">
            <h2>Summary Statistics</h2>
            <div class="stats-grid">
                <div class="stat-box">
                    <div class="value">{summary.get('total_events', 0)}</div>
                    <div class="label">Total Events</div>
                </div>
                <div class="stat-box">
                    <div class="value">{summary.get('total_alerts', 0)}</div>
                    <div class="label">Total Alerts</div>
                </div>
                <div class="stat-box">
                    <div class="value">{summary.get('suspicious_events', 0)}</div>
                    <div class="label">Suspicious</div>
                </div>
                <div class="stat-box">
                    <div class="value" style="color: #ff0000;">{summary.get('critical_alerts', 0)}</div>
                    <div class="label">Critical</div>
                </div>
                <div class="stat-box">
                    <div class="value" style="color: #ff6600;">{summary.get('high_alerts', 0)}</div>
                    <div class="label">High</div>
                </div>
                <div class="stat-box">
                    <div class="value" style="color: #ffcc00;">{summary.get('medium_alerts', 0)}</div>
                    <div class="label">Medium</div>
                </div>
            </div>
        </div>
        
        <div class="card">
            <h2>Event Distribution</h2>
            <table>
                <tr><th>Event Type</th><th>Count</th></tr>
"""
            event_dist = report.get("event_distribution", {})
            if event_dist:
                for etype, count in sorted(event_dist.items(), key=lambda x: x[1], reverse=True):
                    html += f"<tr><td>{etype}</td><td>{count}</td></tr>"
            else:
                html += "<tr><td colspan='2' class='no-data'>No events recorded</td></tr>"
            
            html += """
            </table>
        </div>
        
        <div class="card">
            <h2>Risk Distribution</h2>
            <table>
                <tr><th>Risk Level</th><th>Count</th></tr>
"""
            for level, count in report.get("risk_distribution", {}).items():
                tag_class = level.lower()
                html += f"<tr><td><span class='tag tag-{tag_class}'>{level}</span></td><td>{count}</td></tr>"
            
            html += """
            </table>
        </div>
        
        <div class="card">
            <h2>Top Threats</h2>
"""
            top_threats = report.get("top_threats", [])
            if top_threats:
                for threat in top_threats:
                    risk = threat.get("risk_score", 0) or 0
                    risk_class = "critical" if risk >= 80 else "high" if risk >= 60 else "medium" if risk >= 30 else "low"
                    risk_factors = threat.get("risk_factors", [])
                    factors_str = ", ".join(risk_factors[:3]) if risk_factors else "No specific factors"
                    data = threat.get("data", {})
                    
                    html += f"""
            <div class="threat-item risk-{risk_class}">
                <strong>{threat.get('type', 'Unknown')}</strong> - Risk Score: <span class="tag tag-{risk_class}">{risk:.0f}</span>
                <br><small><b>Details:</b> {data.get('name', 'N/A')} (PID: {data.get('pid', 'N/A')})</small>
                <br><small><b>Factors:</b> {factors_str}</small>
                <br><small><b>Time:</b> {threat.get('timestamp', 'N/A')}</small>
            </div>
"""
            else:
                html += "<p class='no-data'>No threats detected - System appears secure</p>"
            
            html += "</div>"
            
            # Recent events section
            html += """
        <div class="card">
            <h2>Recent Events</h2>
            <div class="event-list">
"""
            recent_events = report.get("recent_events", [])
            if recent_events:
                for event in recent_events[:15]:
                    risk = event.get("risk_score", 0) or 0
                    risk_class = "critical" if risk >= 80 else "high" if risk >= 60 else "medium" if risk >= 30 else "info"
                    html += f"""
                <div class="event-item">
                    <span>{event.get('timestamp', 'N/A')[:19]} - {event.get('summary', 'Unknown')}</span>
                    <span class="tag tag-{risk_class}">{risk:.0f}</span>
                </div>
"""
            else:
                html += "<p class='no-data'>No recent events</p>"
            
            html += """
            </div>
        </div>
"""
        
        elif report_type == "incident":
            html += f"""
        <div class="card">
            <h2>Incident Details</h2>
            <table>
                <tr><th>Field</th><th>Value</th></tr>
                <tr><td>Incident ID</td><td>{report.get('incident_id', 'N/A')}</td></tr>
                <tr><td>Severity</td><td><span class="tag tag-{report.get('severity', 'low').lower()}">{report.get('severity', 'N/A')}</span></td></tr>
                <tr><td>Risk Score</td><td>{report.get('risk_score', 'N/A')}</td></tr>
                <tr><td>Status</td><td>{report.get('status', 'N/A')}</td></tr>
            </table>
        </div>
        
        <div class="card">
            <h2>Recommendations</h2>
            <ul style="padding-left: 20px;">
"""
            for rec in report.get("recommendations", []):
                html += f"<li style='margin-bottom: 8px;'>{rec}</li>"
            
            html += """
            </ul>
        </div>
"""
        
        html += f"""
        <div class="footer">
            <p>Generated by AI-EDR System | Report ID: {report_id}</p>
            <p>Confidential Security Report - {generated_at}</p>
        </div>
    </div>
</body>
</html>
"""
        return html
    
    def export_json(self, report: dict, filename: Optional[str] = None) -> str:
        """Export report as JSON with proper naming."""
        if not filename:
            filename = self._generate_filename("json")
        
        filepath = self.output_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, default=str)
        
        logger.info(f"JSON report exported to {filepath}")
        return str(filepath)
    
    def export_text(self, report: dict, filename: Optional[str] = None) -> str:
        """Export report as plain text with proper naming."""
        if not filename:
            filename = self._generate_filename("txt")
        
        filepath = self.output_dir / filename
        generated_at = report.get("generated_at", "N/A")
        report_id = report.get("report_id", "N/A")
        
        lines = [
            "=" * 70,
            "                    AI-EDR SECURITY REPORT",
            "=" * 70,
            f"Report ID:    {report_id}",
            f"Generated:    {generated_at}",
            f"Report Type:  {report.get('report_type', 'N/A').upper()}",
            "-" * 70
        ]
        
        if report.get("report_type") == "summary":
            summary = report.get("summary", {})
            lines.extend([
                "",
                "SUMMARY STATISTICS",
                "-" * 40,
                f"  Total Events:      {summary.get('total_events', 0)}",
                f"  Total Alerts:      {summary.get('total_alerts', 0)}",
                f"  Suspicious Events: {summary.get('suspicious_events', 0)}",
                f"  Critical Alerts:   {summary.get('critical_alerts', 0)}",
                f"  High Alerts:       {summary.get('high_alerts', 0)}",
                f"  Medium Alerts:     {summary.get('medium_alerts', 0)}",
                "",
                "EVENT DISTRIBUTION",
                "-" * 40
            ])
            for etype, count in report.get("event_distribution", {}).items():
                lines.append(f"  {etype}: {count}")
            
            lines.extend([
                "",
                "RISK DISTRIBUTION",
                "-" * 40
            ])
            for level, count in report.get("risk_distribution", {}).items():
                lines.append(f"  {level}: {count}")
            
            lines.extend([
                "",
                "TOP THREATS",
                "-" * 40
            ])
            for i, threat in enumerate(report.get("top_threats", []), 1):
                lines.append(f"  {i}. {threat.get('type', 'Unknown')}")
                lines.append(f"     Risk Score: {threat.get('risk_score', 0)}")
                lines.append(f"     Time: {threat.get('timestamp', 'N/A')}")
                factors = threat.get('risk_factors', [])
                if factors:
                    lines.append(f"     Factors: {', '.join(factors[:2])}")
                lines.append("")
            
            if not report.get("top_threats"):
                lines.append("  No threats detected")
        
        lines.extend([
            "",
            "=" * 70,
            f"End of Report - {report_id}",
            "=" * 70
        ])
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        
        logger.info(f"Text report exported to {filepath}")
        return str(filepath)
