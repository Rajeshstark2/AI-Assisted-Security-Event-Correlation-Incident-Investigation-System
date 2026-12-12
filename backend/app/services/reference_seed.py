from sqlalchemy import inspect
from sqlalchemy.orm import Session

from app.models.entities import AppSetting, DetectionRule, MitreTechnique

DEFAULT_MITRE_TECHNIQUES = [
    {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained.",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence / Privilege Escalation",
        "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.",
        "url": "https://attack.mitre.org/techniques/T1059/",
    },
    {
        "technique_id": "T1059.001",
        "name": "PowerShell",
        "tactic": "Execution",
        "description": "Adversaries may abuse PowerShell commands and scripts for execution.",
        "url": "https://attack.mitre.org/techniques/T1059/001/",
    },
    {
        "technique_id": "T1059.004",
        "name": "Unix Shell",
        "tactic": "Execution",
        "description": "Adversaries may abuse Unix shell commands and scripts for execution.",
        "url": "https://attack.mitre.org/techniques/T1059/004/",
    },
    {
        "technique_id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to dump credentials to obtain account login and credential material.",
        "url": "https://attack.mitre.org/techniques/T1003/",
    },
    {
        "technique_id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": "Adversaries may steal data by exfiltrating it over an existing command and control channel.",
        "url": "https://attack.mitre.org/techniques/T1041/",
    },
    {
        "technique_id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using OSI application layer protocols to avoid detection by blending in with existing traffic.",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
    {
        "technique_id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Adversaries may transfer tools or other files from an external system into a compromised environment.",
        "url": "https://attack.mitre.org/techniques/T1105/",
    },
    {
        "technique_id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "description": "Adversaries may circumvent mechanisms designed to control elevate privileges to gain higher-level permissions.",
        "url": "https://attack.mitre.org/techniques/T1548/",
    },
]

DEFAULT_DETECTION_RULES = [
    {
        "rule_id": "RULE-AUTH-001",
        "name": "Repeated Failed Authentication Attempts (Brute Force)",
        "description": "Detects multiple failed authentication events grouped by target host, username, and source IP within a configurable time window.",
        "category": "authentication",
        "severity": "high",
        "enabled": True,
        "mitre_technique_id": "T1110",
        "conditions_config": {"threshold": 5, "window_seconds": 300},
        "recommended_steps": [
            "Verify whether the source IP belongs to an authorized administrative subnet or VPN.",
            "Check if any subsequent authentication succeeded for the targeted account.",
            "Review account lockout and MFA logs for the affected username.",
        ],
    },
    {
        "rule_id": "RULE-AUTH-002",
        "name": "Successful Authentication Following Repeated Failures",
        "description": "Detects a successful login from a source IP/username pair that experienced at least 3 failed attempts within the prior window.",
        "category": "authentication",
        "severity": "critical",
        "enabled": True,
        "mitre_technique_id": "T1078",
        "conditions_config": {"prior_failures_threshold": 3, "window_seconds": 600},
        "recommended_steps": [
            "Validate immediately with the account owner whether the login was legitimate.",
            "Inspect post-authentication process execution and session activity on the target host.",
            "Rotate credentials or revoke active session tokens if unauthorized access is confirmed.",
        ],
    },
    {
        "rule_id": "RULE-PROC-001",
        "name": "Suspicious Process or Script Interpreter Execution",
        "description": "Detects execution of high-risk interpreter flags (encoded PowerShell, hidden windows, curl/wget pipe-to-shell, or reverse-shell patterns).",
        "category": "process",
        "severity": "high",
        "enabled": True,
        "mitre_technique_id": "T1059",
        "conditions_config": {
            "process_names": ["powershell.exe", "pwsh", "cmd.exe", "bash", "sh", "python", "python3", "nc", "ncat"],
            "suspicious_patterns": [
                "-enc",
                "-encodedcommand",
                "frombase64string",
                "iex(",
                "invoke-expression",
                "| sh",
                "| bash",
                "/dev/tcp/",
                "bash -i",
                "nc -e",
            ],
        },
        "recommended_steps": [
            "Inspect the full command line and parent process lineage.",
            "Decode any obfuscated or Base64-encoded payload offline in a safe environment.",
            "Check for newly created files or persistence entries around the event timestamp.",
        ],
    },
    {
        "rule_id": "RULE-CMD-001",
        "name": "Sensitive Credential Access or Privilege Command Activity",
        "description": "Detects commands targeting credential stores (/etc/shadow, SAM/LSASS, mimikatz) or unauthorized privilege-escalation patterns without flagging routine benign admin commands.",
        "category": "command",
        "severity": "high",
        "enabled": True,
        "mitre_technique_id": "T1003",
        "conditions_config": {
            "patterns": [
                "/etc/shadow",
                "lsass",
                "sekurlsa",
                "procdump",
                "reg save hklm\\sam",
                "chmod 4755",
                "chmod u+s",
                "cat ~/.ssh/id_rsa",
            ]
        },
        "recommended_steps": [
            "Confirm whether an authorized maintenance ticket covers credential-store inspection.",
            "Examine the executing user's preceding authentication origin.",
            "Assess potential credential exposure and rotate affected secrets if unauthorized.",
        ],
    },
    {
        "rule_id": "RULE-NET-001",
        "name": "Unusual Outbound Connection Condition",
        "description": "Flags outbound connections to non-RFC1918 destinations over uncommon administrative/C2 ports or paired with suspicious byte volume or interpreter processes.",
        "category": "network",
        "severity": "medium",
        "enabled": True,
        "mitre_technique_id": "T1071",
        "conditions_config": {
            "flagged_ports": [4444, 5555, 6666, 1337, 31337, 9001, 8443, 8081],
            "require_external_ip": True,
            "high_bytes_threshold": 10485760,
        },
        "recommended_steps": [
            "Identify the local process and user initiating the outbound connection.",
            "Verify the destination IP/port against approved business services and threat intelligence.",
            "Correlate outbound timing with preceding process execution or file access events.",
        ],
    },
]

DEFAULT_SETTINGS = {
    "detection": {
        "brute_force_threshold": 5,
        "brute_force_window_seconds": 300,
        "prior_failures_threshold": 3,
    },
    "correlation": {
        "window_seconds": 1800,
        "min_score_for_incident": 0.45,
    },
}


def ensure_reference_data(db: Session) -> None:
    inspector = inspect(db.bind)
    if not inspector.has_table("mitre_techniques"):
        return

    for item in DEFAULT_MITRE_TECHNIQUES:
        existing = db.query(MitreTechnique).filter_by(technique_id=item["technique_id"]).first()
        if not existing:
            db.add(MitreTechnique(**item))

    if inspector.has_table("detection_rules"):
        for rule in DEFAULT_DETECTION_RULES:
            existing = db.query(DetectionRule).filter_by(rule_id=rule["rule_id"]).first()
            if not existing:
                db.add(DetectionRule(**rule))

    if inspector.has_table("app_settings"):
        for key, val in DEFAULT_SETTINGS.items():
            existing = db.query(AppSetting).filter_by(key=key).first()
            if not existing:
                db.add(AppSetting(key=key, value=val))

    db.commit()
