"""
AI Security Assistant — local, rule-based explainer (optional remote LLM hook).

Explains alerts, suggests remediation and drafts technical narratives.
"""

from __future__ import annotations

import logging
from typing import Optional

import requests

import config
from utils.risk import RiskLevel, SecurityEvent, ThreatType

logger = logging.getLogger(__name__)

REMEDIATION = {
    ThreatType.RANSOMWARE: [
        "Disconnect the host from the network if encryption is ongoing.",
        "Terminate the offending process and quarantine related binaries.",
        "Restore files from known-good backups; do not pay ransom.",
        "Rotate credentials that may have been exposed.",
    ],
    ThreatType.BACKDOOR: [
        "Kill the process and quarantine the binary.",
        "Block remote C2 IP/port at the firewall.",
        "Audit persistence (Run keys, services, scheduled tasks).",
        "Reset passwords and review lateral movement.",
    ],
    ThreatType.KEYLOGGER: [
        "Terminate the process immediately.",
        "Quarantine the executable.",
        "Change passwords from a clean device.",
        "Inspect startup entries for persistence.",
    ],
    ThreatType.POWERSHELL_ACTIVITY: [
        "Review the full command line for encoded payloads.",
        "Block the parent process if malicious.",
        "Enable Constrained Language Mode / Script Block Logging.",
        "Hunt for follow-on downloads in Temp and Downloads.",
    ],
    ThreatType.NETWORK_THREAT: [
        "Block the remote IP at the host firewall.",
        "Identify the local process owning the socket.",
        "Check threat intelligence for the remote indicator.",
        "Capture PCAP if deeper analysis is required.",
    ],
    ThreatType.SUSPICIOUS_PROCESS: [
        "Verify digital signature and publisher.",
        "Check whether the path is Temp/Downloads.",
        "Scan the binary with YARA and hash IOC lookup.",
        "Quarantine if unsigned and unexpected.",
    ],
}


class AISecurityAssistant:
    def __init__(self) -> None:
        self.enabled = config.AI_ENABLED

    def explain(self, event: SecurityEvent) -> str:
        if not self.enabled:
            return "AI assistant disabled."

        # Optional remote LLM
        if not config.AI_USE_LOCAL_ONLY and config.AI_API_URL:
            remote = self._remote_explain(event)
            if remote:
                return remote

        return self._local_explain(event)

    def suggest(self, event: SecurityEvent) -> list[str]:
        tips = list(REMEDIATION.get(event.threat_type, []))
        if not tips:
            tips = [
                "Investigate the process path and digital signature.",
                "Scan the file with the malware engine.",
                "Quarantine if risk remains high.",
                "Document the incident in the security log.",
            ]
        if event.risk_level == RiskLevel.CRITICAL:
            tips.insert(0, "Treat as active incident — contain first, analyze second.")
        return tips

    def technical_report(self, event: SecurityEvent) -> str:
        lines = [
            f"# Incident Analysis — {event.title}",
            "",
            f"**Event ID:** {event.event_id}",
            f"**Timestamp (UTC):** {event.timestamp}",
            f"**Module:** {event.module}",
            f"**Threat type:** {event.threat_type.value}",
            f"**Risk:** {event.risk_level.value.upper()}",
            "",
            "## Summary",
            self.explain(event),
            "",
            "## Indicators",
            f"- Process: {event.process_name or 'n/a'} (PID {event.process_pid or 'n/a'})",
            f"- Path: {event.process_path or event.file_path or 'n/a'}",
            f"- SHA-256: {event.file_hash or 'n/a'}",
            f"- Signature: {event.digital_signature or 'n/a'}",
            f"- Remote: {event.remote_ip or 'n/a'}:{event.remote_port or 'n/a'}",
            f"- Action taken: {event.action_taken or 'none'}",
            "",
            "## Recommended actions",
        ]
        for i, tip in enumerate(self.suggest(event), 1):
            lines.append(f"{i}. {tip}")
        return "\n".join(lines)

    def _local_explain(self, event: SecurityEvent) -> str:
        name = event.process_name or (Path_name(event.file_path) if event.file_path else "unknown")
        parts = [
            f"Rilevato evento sospetto: **{name}**.",
            f"Motivo: {event.reason or 'Analisi comportamentale / motore di rilevamento'}.",
        ]
        if event.file_path or event.process_path:
            path = event.process_path or event.file_path
            parts.append(f"Percorso coinvolto: `{path}`.")
        if event.digital_signature:
            parts.append(f"Firma digitale: {event.digital_signature}.")
        else:
            if event.file_path or event.process_path:
                parts.append("Firma digitale non disponibile o file non firmato.")
        if event.remote_ip:
            parts.append(
                f"Il processo comunica con l'IP remoto {event.remote_ip}"
                + (f":{event.remote_port}" if event.remote_port else "")
                + "."
            )
        if event.threat_type == ThreatType.RANSOMWARE:
            parts.append(
                "Il pattern di modifiche ai file è coerente con attività ransomware "
                "(rinomini massivi / estensioni di crittografia)."
            )
        risk = event.risk_level.value.upper()
        parts.append(f"Livello di rischio assegnato: {risk}.")
        return " ".join(parts)

    def _remote_explain(self, event: SecurityEvent) -> Optional[str]:
        try:
            headers = {"Content-Type": "application/json"}
            if config.AI_API_KEY:
                headers["Authorization"] = f"Bearer {config.AI_API_KEY}"
            payload = {
                "prompt": (
                    "Explain this security alert for an endpoint user in Italian, "
                    "concisely and technically:\n" + str(event.to_dict())
                )
            }
            resp = requests.post(config.AI_API_URL, json=payload, headers=headers, timeout=20)
            if resp.ok:
                data = resp.json()
                return data.get("text") or data.get("explanation") or data.get("content")
        except Exception:
            logger.debug("Remote AI explain failed", exc_info=True)
        return None


def Path_name(path: Optional[str]) -> str:
    if not path:
        return "unknown"
    from pathlib import Path
    return Path(path).name


ai_assistant = AISecurityAssistant()
