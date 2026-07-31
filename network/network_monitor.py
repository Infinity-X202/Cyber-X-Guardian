"""
Network security monitor.

Inspects TCP/UDP connections, open ports, suspicious remotes and DNS hints.
Optional threat-intelligence API enrichment.
"""

from __future__ import annotations

import logging
import socket
import threading
import time
from pathlib import Path
from typing import Optional, Set

import psutil
import requests

import config
from core import bus
from utils.risk import RiskLevel, SecurityEvent, ThreatType

logger = logging.getLogger(__name__)


class NetworkMonitor:
    def __init__(self) -> None:
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._blacklist: Set[str] = set()
        self._seen_connections: Set[tuple] = set()
        self._load_blacklist()

    def _load_blacklist(self) -> None:
        path = Path(config.LOCAL_IP_BLACKLIST)
        if not path.exists():
            return
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                # Skip localhost placeholders in sample list for noise reduction
                if line in {"0.0.0.0", "127.0.0.1", "::1"}:
                    continue
                self._blacklist.add(line)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, name="CXG-Network", daemon=True)
        self._thread.start()
        logger.info("Network monitor started")

    def stop(self) -> None:
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    @property
    def is_running(self) -> bool:
        return self._running

    def _loop(self) -> None:
        while self._running:
            try:
                self._check_connections()
                self._check_listening_ports()
            except Exception:
                logger.exception("Network monitor error")
            time.sleep(config.NETWORK_POLL_INTERVAL)

    def _check_connections(self) -> None:
        for conn in psutil.net_connections(kind="inet"):
            try:
                if not conn.raddr:
                    continue
                remote_ip = conn.raddr.ip
                remote_port = conn.raddr.port
                local_port = conn.laddr.port if conn.laddr else None
                status = conn.status
                pid = conn.pid
                key = (pid, remote_ip, remote_port, status)
                if key in self._seen_connections:
                    continue
                self._seen_connections.add(key)

                # Bound memory of seen set
                if len(self._seen_connections) > 5000:
                    self._seen_connections = set(list(self._seen_connections)[-2000:])

                proc_name = None
                proc_path = None
                if pid:
                    try:
                        p = psutil.Process(pid)
                        proc_name = p.name()
                        proc_path = p.exe()
                    except (psutil.Error, OSError):
                        pass

                risk = RiskLevel.INFO
                reasons: list[str] = []

                if remote_ip in self._blacklist:
                    risk = RiskLevel.CRITICAL
                    reasons.append("Remote IP is on local blacklist")

                if remote_port in config.SUSPICIOUS_PORTS or local_port in config.SUSPICIOUS_PORTS:
                    risk = max(risk, RiskLevel.HIGH, key=lambda r: r.score)
                    reasons.append(f"Suspicious port in use: {remote_port or local_port}")

                # Private->external unusual high ports from temp processes handled by correlation elsewhere
                if config.ENABLE_THREAT_INTEL and risk.score >= RiskLevel.MEDIUM.score:
                    intel = self._query_threat_intel(remote_ip)
                    if intel:
                        reasons.append(intel)
                        risk = RiskLevel.HIGH

                if risk.score >= RiskLevel.MEDIUM.score:
                    bus.publish(
                        SecurityEvent(
                            threat_type=ThreatType.NETWORK_THREAT,
                            risk_level=risk,
                            title=f"Suspicious connection to {remote_ip}:{remote_port}",
                            reason="; ".join(reasons) or "Anomalous network activity",
                            process_name=proc_name,
                            process_pid=pid,
                            process_path=proc_path,
                            remote_ip=remote_ip,
                            remote_port=remote_port,
                            module="network",
                            metadata={"status": status, "family": str(conn.family)},
                        )
                    )
            except (psutil.Error, OSError):
                continue

    def _check_listening_ports(self) -> None:
        for conn in psutil.net_connections(kind="inet"):
            try:
                if conn.status != psutil.CONN_LISTEN or not conn.laddr:
                    continue
                port = conn.laddr.port
                if port in config.SUSPICIOUS_PORTS:
                    pid = conn.pid
                    proc_name = None
                    if pid:
                        try:
                            proc_name = psutil.Process(pid).name()
                        except (psutil.Error, OSError):
                            pass
                    bus.publish(
                        SecurityEvent(
                            threat_type=ThreatType.OPEN_PORT,
                            risk_level=RiskLevel.HIGH,
                            title=f"Suspicious listening port {port}",
                            reason="Port commonly associated with backdoors / RATs",
                            process_name=proc_name,
                            process_pid=pid,
                            remote_port=port,
                            module="network",
                        )
                    )
            except (psutil.Error, OSError):
                continue

    def _query_threat_intel(self, ip: str) -> Optional[str]:
        if not config.THREAT_INTEL_API_URL:
            return None
        try:
            headers = {}
            if config.THREAT_INTEL_API_KEY:
                headers["Authorization"] = f"Bearer {config.THREAT_INTEL_API_KEY}"
            resp = requests.get(
                config.THREAT_INTEL_API_URL,
                params={"ip": ip},
                headers=headers,
                timeout=5,
            )
            if resp.ok:
                data = resp.json()
                if data.get("malicious"):
                    return f"Threat intel: {data.get('reason', 'flagged malicious')}"
        except Exception:
            logger.debug("Threat intel query failed for %s", ip, exc_info=True)
        return None

    def resolve_dns_hint(self, hostname: str) -> Optional[SecurityEvent]:
        """Optional helper for suspicious DNS names."""
        lowered = hostname.lower()
        suspicious_tlds = (".onion", ".bit", ".zip", ".mov")
        suspicious_tokens = ("c2", "malware", "phishing", "botnet", "pastebin")
        if any(lowered.endswith(t) for t in suspicious_tlds) or any(t in lowered for t in suspicious_tokens):
            return SecurityEvent(
                threat_type=ThreatType.SUSPICIOUS_DNS,
                risk_level=RiskLevel.HIGH,
                title=f"Suspicious DNS name: {hostname}",
                reason="Hostname matches suspicious DNS heuristics",
                module="network",
                metadata={"hostname": hostname},
            )
        return None

    def get_connection_snapshot(self) -> list[dict]:
        """Return current connections for dashboard."""
        rows = []
        for conn in psutil.net_connections(kind="inet"):
            try:
                if not conn.raddr and conn.status != psutil.CONN_LISTEN:
                    continue
                pid = conn.pid
                name = None
                if pid:
                    try:
                        name = psutil.Process(pid).name()
                    except (psutil.Error, OSError):
                        pass
                rows.append(
                    {
                        "pid": pid,
                        "process": name,
                        "status": conn.status,
                        "local": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                        "remote": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "",
                    }
                )
            except (psutil.Error, OSError):
                continue
        return rows[:200]


network_monitor = NetworkMonitor()
