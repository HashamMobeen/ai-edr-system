"""
MITRE ATT&CK tagging helper
"""
from typing import List


# Simple mapping from risk factor keywords to ATT&CK techniques
MITRE_MAP = {
    "encoded powershell": "T1059.001",
    "powershell": "T1059.001",
    "cmd.exe": "T1059",
    "reverse shell": "T1059",
    "suspicious port": "T1041",
    "beacon": "T1071",
    "c2": "T1071",
    "ransomware": "T1486",
    "encrypt": "T1486",
    "credential": "T1003",
    "mimikatz": "T1003",
    "lsass": "T1003",
    "file in suspicious location": "T1074",
    "temp directory": "T1074",
    "startup": "T1547",
    "unsigned": "T1553",
}


def tag_mitre(risk_factors: List[str]) -> List[str]:
    tags = []
    for rf in risk_factors or []:
        rf_lower = rf.lower()
        for key, tech in MITRE_MAP.items():
            if key in rf_lower and tech not in tags:
                tags.append(tech)
    return tags





