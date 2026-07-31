"""
Guided AI Remediation Analyzer (V0.3).

Builds step-by-step remediation plans from security events / emergency findings.
Local rule-based by default; optional remote LLM hook via config.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

import config
from core.event_manager import RiskLevel, SecurityEvent, ThreatType

logger = logging.getLogger(__name__)


@dataclass
class RemediationStep:
    """Single guided action in a remediation plan."""

    step_id: str
    title: str
    description: str
    action_type: str  # review | quarantine | disable_startup | kill_process | cleanup | network_block | manual
    priority: int = 50  # higher first
    requires_confirm: bool = True
    safe: bool = True
    target_path: str = ""
    target_pid: Optional[int] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RemediationPlan:
    """Full guided remediation narrative + ordered steps."""

    summary: str
    risk: str
    explanation: str
    steps: list[RemediationStep] = field(default_factory=list)
    source: str = "local"

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "risk": self.risk,
            "explanation": self.explanation,
            "source": self.source,
            "steps": [s.to_dict() for s in self.steps],
        }

    def format_text(self) -> str:
        lines = [
            f"## {self.summary}",
            f"Rischio: {self.risk}",
            "",
            "### Perché è sospetto",
            self.explanation,
            "",
            "### Piano di remediation",
        ]
        for i, step in enumerate(self.steps, 1):
            confirm = " (richiede conferma)" if step.requires_confirm else ""
            lines.append(f"{i}. **{step.title}**{confirm}")
            lines.append(f"   {step.description}")
            if step.target_path:
                lines.append(f"   Target: `{step.target_path}`")
        return "\n".join(lines)


class RemediationAnalyzer:
    """Create guided remediation plans for findings and events."""

    def explain_finding(self, finding: Any) -> str:
        """Italian explanation for a recovery Finding-like object."""
        name = getattr(finding, "name", "") or "elemento"
        path = getattr(finding, "path", "") or ""
        reason = getattr(finding, "reason", "") or ""
        category = getattr(finding, "category", "") or "general"
        parts = [f"«{name}» risulta sospetto."]
        if reason:
            parts.append(f"Motivo rilevato: {reason}.")
        path_l = path.lower()
        if "temp" in path_l or "appdata\\local\\temp" in path_l.replace("/", "\\"):
            parts.append("Si trova in una cartella temporanea, tipica di dropper e payload.")
        if "appdata" in path_l and "temp" not in path_l:
            parts.append("Risiede in AppData, spesso usata per persistenza utente.")
        if "unsigned" in reason.lower() or "firma" in reason.lower():
            parts.append("Non risulta firmato digitalmente.")
        if category == "startup":
            parts.append(
                "Si avvia automaticamente all'accesso: se non riconosciuto, "
                "va disabilitato dopo conferma."
            )
        if category == "process":
            parts.append("È un processo attivo: verifica il percorso e l'editore prima di terminarlo.")
        if category == "browser":
            parts.append("Interessa la configurazione del browser (proxy/homepage/estensioni).")
        return " ".join(parts)

    def plan_from_finding(self, finding: Any) -> RemediationPlan:
        category = getattr(finding, "category", "general") or "general"
        risk = getattr(finding, "risk", "MEDIUM") or "MEDIUM"
        name = getattr(finding, "name", "") or "unknown"
        path = getattr(finding, "path", "") or ""
        pid = getattr(finding, "process_pid", None)
        explanation = self.explain_finding(finding)
        steps: list[RemediationStep] = []

        steps.append(
            RemediationStep(
                step_id="review",
                title="Esamina l'indicatore",
                description=f"Verifica se riconosci «{name}» e se il percorso è legittimo.",
                action_type="review",
                priority=100,
                requires_confirm=False,
                target_path=path,
            )
        )

        if category == "malware" and path:
            steps.append(
                RemediationStep(
                    step_id="quarantine",
                    title="Metti in quarantena il file",
                    description=(
                        "Backup automatico + isolamento cifrato. "
                        "Non elimina in modo permanente i file di sistema."
                    ),
                    action_type="quarantine",
                    priority=90,
                    requires_confirm=True,
                    target_path=path,
                    metadata={"finding_id": getattr(finding, "finding_id", "")},
                )
            )
        if category == "startup":
            steps.append(
                RemediationStep(
                    step_id="disable_startup",
                    title="Disabilita voce di avvio",
                    description=(
                        "Crea un backup e disabilita la persistenza "
                        "(Startup folder / Registry Run / Task). Richiede conferma."
                    ),
                    action_type="disable_startup",
                    priority=85,
                    requires_confirm=True,
                    target_path=path,
                    metadata={
                        "source": (getattr(finding, "details", {}) or {}).get("source"),
                        "location": (getattr(finding, "details", {}) or {}).get("location"),
                        "name": name,
                        "finding_id": getattr(finding, "finding_id", ""),
                    },
                )
            )
        if category == "process" and pid:
            steps.append(
                RemediationStep(
                    step_id="kill_process",
                    title="Termina processo sospetto",
                    description="Chiude il processo solo dopo conferma esplicita.",
                    action_type="kill_process",
                    priority=80,
                    requires_confirm=True,
                    target_pid=pid,
                    target_path=path,
                )
            )
        if category in ("cleanup", "health"):
            steps.append(
                RemediationStep(
                    step_id="cleanup",
                    title="Apri Cleanup Wizard",
                    description="Mostra anteprima dei file temporanei eliminabili in sicurezza.",
                    action_type="cleanup",
                    priority=70,
                    requires_confirm=True,
                )
            )
        if category == "browser":
            steps.append(
                RemediationStep(
                    step_id="browser_manual",
                    title="Correggi impostazioni browser",
                    description=(
                        "Apri le impostazioni di Chrome/Edge/Firefox e ripristina "
                        "homepage/proxy; rimuovi estensioni non riconosciute."
                    ),
                    action_type="manual",
                    priority=75,
                    requires_confirm=False,
                    target_path=path,
                )
            )

        steps.append(
            RemediationStep(
                step_id="verify",
                title="Verifica post-azione",
                description="Riesegui Emergency Scan o controlla Live Monitor dopo le azioni.",
                action_type="review",
                priority=10,
                requires_confirm=False,
            )
        )

        steps.sort(key=lambda s: s.priority, reverse=True)
        return RemediationPlan(
            summary=f"Remediation guidata: {name}",
            risk=str(risk).upper(),
            explanation=explanation,
            steps=steps,
        )

    def plan_from_event(self, event: SecurityEvent) -> RemediationPlan:
        """Build plan from a SecurityEvent (dashboard / live monitor)."""
        explanation = self._explain_event(event)
        steps: list[RemediationStep] = [
            RemediationStep(
                step_id="review",
                title="Leggi l'alert",
                description=event.reason or event.description or event.title,
                action_type="review",
                priority=100,
                requires_confirm=False,
                target_path=event.process_path or event.file_path or "",
            )
        ]
        path = event.file_path or event.process_path or ""
        if path and event.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL, RiskLevel.MEDIUM):
            steps.append(
                RemediationStep(
                    step_id="quarantine",
                    title="Quarantena file correlato",
                    description="Isola il file sospetto con backup preliminare.",
                    action_type="quarantine",
                    priority=90,
                    requires_confirm=True,
                    target_path=path,
                )
            )
        if event.process_pid and event.threat_type in (
            ThreatType.SUSPICIOUS_PROCESS,
            ThreatType.RANSOMWARE,
            ThreatType.BACKDOOR,
            ThreatType.POWERSHELL_ACTIVITY,
        ):
            steps.append(
                RemediationStep(
                    step_id="kill_process",
                    title="Termina processo",
                    description=f"PID {event.process_pid} — solo con conferma.",
                    action_type="kill_process",
                    priority=85,
                    requires_confirm=True,
                    target_pid=event.process_pid,
                    target_path=event.process_path or "",
                )
            )
        if event.remote_ip:
            steps.append(
                RemediationStep(
                    step_id="block_ip",
                    title="Blocca IP remoto",
                    description=f"Aggiungi regola firewall per {event.remote_ip}.",
                    action_type="network_block",
                    priority=70,
                    requires_confirm=True,
                    metadata={"ip": event.remote_ip},
                )
            )
        if event.threat_type in (ThreatType.STARTUP_CHANGE, ThreatType.REGISTRY_CHANGE):
            steps.append(
                RemediationStep(
                    step_id="disable_startup",
                    title="Disabilita persistenza",
                    description="Rimuovi/disabilita la voce di avvio dopo backup.",
                    action_type="disable_startup",
                    priority=80,
                    requires_confirm=True,
                    target_path=path,
                    metadata={"name": event.process_name or event.title},
                )
            )
        steps.append(
            RemediationStep(
                step_id="verify",
                title="Verifica",
                description="Controlla che l'alert non si ripresenti.",
                action_type="review",
                priority=10,
                requires_confirm=False,
            )
        )
        steps.sort(key=lambda s: s.priority, reverse=True)
        return RemediationPlan(
            summary=f"Remediation: {event.title or event.event_type.value}",
            risk=event.risk_level.value.upper(),
            explanation=explanation,
            steps=steps,
        )

    def plan_from_findings(self, findings: list[Any], limit: int = 5) -> RemediationPlan:
        """Aggregate plan for top findings (e.g. after emergency scan)."""
        ranked = sorted(
            findings,
            key=lambda f: (
                {"HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(getattr(f, "risk", "LOW"), 0),
                getattr(f, "risk_score", 0),
            ),
            reverse=True,
        )
        top = ranked[:limit]
        if not top:
            return RemediationPlan(
                summary="Nessuna remediation necessaria",
                risk="LOW",
                explanation="Non risultano finding elevati da correggere.",
                steps=[
                    RemediationStep(
                        step_id="ok",
                        title="Mantieni monitoraggio",
                        description="Tieni attiva la protezione realtime.",
                        action_type="review",
                        requires_confirm=False,
                        priority=1,
                    )
                ],
            )

        steps: list[RemediationStep] = []
        explanations = []
        for f in top:
            plan = self.plan_from_finding(f)
            explanations.append(plan.explanation)
            for s in plan.steps:
                if s.action_type == "review" and s.step_id == "verify":
                    continue
                # uniquify
                s.step_id = f"{s.step_id}_{str(getattr(f, 'finding_id', id(f)))[:8]}"
                steps.append(s)
        steps.append(
            RemediationStep(
                step_id="verify_all",
                title="Riscan completo",
                description="Esegui di nuovo Emergency Scan per confermare la pulizia.",
                action_type="review",
                priority=5,
                requires_confirm=False,
            )
        )
        steps.sort(key=lambda s: s.priority, reverse=True)
        high = sum(1 for f in findings if getattr(f, "risk", "") == "HIGH")
        return RemediationPlan(
            summary=f"Piano guidato su {len(top)} finding prioritari ({high} HIGH totali)",
            risk="HIGH" if high else "MEDIUM",
            explanation=" ".join(explanations[:3]),
            steps=steps[:20],
        )

    def _explain_event(self, event: SecurityEvent) -> str:
        # Prefer existing assistant narrative when available
        try:
            from ai_assistant.assistant import ai_assistant

            return ai_assistant.explain(event)
        except Exception:
            name = event.process_name or event.title or "processo"
            return (
                f"L'evento «{name}» è classificato {event.risk_level.value.upper()}. "
                f"{event.reason or event.description}"
            )


remediation_analyzer = RemediationAnalyzer()
