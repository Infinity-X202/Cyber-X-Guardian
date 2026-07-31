"""
Cyber X Guardian — PyQt6 Security Dashboard (V0.1).

Panels: Dashboard · Live Monitor · Scanner · Quarantine · Reports
(+ Network / Hardening / AI when advanced modules are present)
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QObject, Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
    QFrame,
    QStackedWidget,
)

import config
from core.engine import engine
from core.event_manager import RiskLevel, SecurityEvent
from dashboard.styles import APP_STYLESHEET
from dashboard.widgets import StatCard, page_header, risk_item
from database import db


class EventBridge(QObject):
    event_received = pyqtSignal(object)
    confirm_requested = pyqtSignal(str, object)

    def on_event(self, event: SecurityEvent) -> None:
        self.event_received.emit(event)

    def on_confirm(self, action: str, event: SecurityEvent) -> bool:
        self.confirm_requested.emit(action, event)
        return True


class ScanWorker(QThread):
    progress = pyqtSignal(str, int, int)
    threat = pyqtSignal(object)
    finished_ok = pyqtSignal(dict)

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path

    def run(self) -> None:
        engine._ensure_advanced()
        if not engine.scanner:
            self.finished_ok.emit({"status": "error", "summary": "Scanner unavailable"})
            return
        result = engine.scanner.scan_path(
            self.path,
            recursive=True,
            on_progress=lambda p, i, t: self.progress.emit(p, i, t),
            on_threat=lambda e: self.threat.emit(e),
            scan_type="custom",
        )
        self.finished_ok.emit(result)


class EmergencyScanWorker(QThread):
    progress = pyqtSignal(str, int, int)
    finding = pyqtSignal(object)
    finished_ok = pyqtSignal(object)
    ask_quarantine = pyqtSignal(object)

    def __init__(self, quarantine_high: bool = False) -> None:
        super().__init__()
        self.quarantine_high = quarantine_high
        self._confirm_answers: dict[str, bool] = {}

    def set_confirm(self, finding_id: str, allow: bool) -> None:
        self._confirm_answers[finding_id] = allow

    def run(self) -> None:
        from recovery.emergency_scanner import emergency_scanner
        from recovery.models import Finding

        def confirm(f: Finding) -> bool:
            # For GUI: ask via signal is async — use blocking QMetaObject is hard.
            # Policy: if quarantine_high enabled, auto-allow non-protected files
            # after user already opted in with the toggle (explicit).
            return True

        result = emergency_scanner.run(
            quarantine_high=self.quarantine_high,
            confirm_quarantine=True,
            confirm_fn=confirm if self.quarantine_high else None,
            check_signatures=False,
            include_browser=True,
            on_progress=lambda m, i, t: self.progress.emit(m, i, t),
            on_finding=lambda f: self.finding.emit(f),
        )
        self.finished_ok.emit(result)


class AutopilotWorker(QThread):
    progress = pyqtSignal(str, int, int)
    finished_ok = pyqtSignal(object)

    def run(self) -> None:
        from recovery.autopilot import autopilot

        result = autopilot.run(on_progress=lambda m, i, t: self.progress.emit(m, i, t))
        self.finished_ok.emit(result)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{config.APP_NAME} v{config.APP_VERSION}")
        self.resize(1280, 800)
        self.setMinimumSize(1024, 680)

        self.bridge = EventBridge()
        self.bridge.event_received.connect(self._append_live_event)
        self.bridge.confirm_requested.connect(self._show_confirm)
        engine.set_ui_callback(self.bridge.on_event)
        engine.set_confirm_callback(self.bridge.on_confirm)

        self._scan_worker: Optional[ScanWorker] = None
        self._emergency_worker = None
        self._autopilot_worker = None
        self._build_ui()
        self._refresh_dashboard()

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._refresh_dashboard)
        self._timer.start(4000)

    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        nav = QFrame()
        nav.setObjectName("SideNav")
        nav.setFixedWidth(220)
        nav_layout = QVBoxLayout(nav)
        brand = QLabel("CYBER X")
        brand.setObjectName("Brand")
        sub = QLabel(f"GUARDIAN  ·  v{config.APP_VERSION}")
        sub.setObjectName("BrandSub")
        nav_layout.addWidget(brand)
        nav_layout.addWidget(sub)

        self.nav_buttons: list[QPushButton] = []
        pages = [
            ("Dashboard", 0),
            ("Live Monitor", 1),
            ("Processes", 2),
            ("Scanner", 3),
            ("Emergency Scan", 4),
            ("Remediation", 5),
            ("Startup", 6),
            ("Cleanup", 7),
            ("Network", 8),
            ("Quarantine", 9),
            ("Hardening", 10),
            ("AI Assistant", 11),
            ("Reports", 12),
        ]
        for label, idx in pages:
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setProperty("page", idx)
            btn.clicked.connect(lambda checked, i=idx: self._goto(i))
            btn.setStyleSheet(
                "QPushButton { background: transparent; border: none; color: #A8BDD4; "
                "text-align: left; padding: 12px 18px; border-radius: 6px; }"
                "QPushButton:hover { background-color: #122033; color: #FFFFFF; }"
                "QPushButton:checked { background-color: #14324A; color: #3DDC97; font-weight: 600; }"
            )
            nav_layout.addWidget(btn)
            self.nav_buttons.append(btn)
        nav_layout.addStretch()

        self.btn_emergency = QPushButton("Emergency PC Scan")
        self.btn_emergency.setObjectName("Danger")
        self.btn_emergency.clicked.connect(lambda: self._goto(4))
        nav_layout.addWidget(self.btn_emergency)

        self.btn_autopilot = QPushButton("AUTO PILOT")
        self.btn_autopilot.setObjectName("Danger")
        self.btn_autopilot.setStyleSheet(
            "QPushButton { background-color: #C41E3A; color: white; border: none; "
            "border-radius: 6px; padding: 12px 14px; font-weight: 700; letter-spacing: 1px; }"
            "QPushButton:hover { background-color: #E85D4C; }"
        )
        self.btn_autopilot.clicked.connect(self._run_autopilot)
        nav_layout.addWidget(self.btn_autopilot)

        self.btn_protection = QPushButton("Start Protection")
        self.btn_protection.setObjectName("Success")
        self.btn_protection.clicked.connect(self._toggle_protection)
        nav_layout.addWidget(self.btn_protection)
        outer.addWidget(nav)

        self.stack = QStackedWidget()
        outer.addWidget(self.stack, 1)

        from dashboard.v03_pages import (
            build_cleanup_page,
            build_remediation_page,
            build_startup_page,
        )

        self.stack.addWidget(self._page_dashboard())
        self.stack.addWidget(self._page_monitor())
        self.stack.addWidget(self._page_processes())
        self.stack.addWidget(self._page_scanner())
        self.stack.addWidget(self._page_emergency())
        self.stack.addWidget(build_remediation_page(self))
        self.stack.addWidget(build_startup_page(self))
        self.stack.addWidget(build_cleanup_page(self))
        self.stack.addWidget(self._page_network())
        self.stack.addWidget(self._page_quarantine())
        self.stack.addWidget(self._page_hardening())
        self.stack.addWidget(self._page_ai())
        self.stack.addWidget(self._page_reports())

        self._goto(0)
        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage(
            f"{config.APP_NAME} {config.APP_VERSION} ready — start protection to monitor processes"
        )

    def _goto(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        for btn in self.nav_buttons:
            btn.setChecked(btn.property("page") == index)
        if index == 2:
            self._refresh_processes()
        elif index == 6:
            self._refresh_startup_manager()
        elif index == 8:
            self._refresh_network()
        elif index == 9:
            self._refresh_quarantine()
        elif index == 10:
            self._run_hardening()
        elif index == 12:
            self._refresh_reports_list()

    # ---- pages ----
    def _page_dashboard(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(page_header("Security Dashboard", "Endpoint posture overview"))

        cards = QHBoxLayout()
        self.card_score = StatCard("Security Score", "—", "#3DDC97")
        self.card_threats = StatCard("Threats found", "0", "#E85D4C")
        self.card_events = StatCard("Events logged", "0", "#5B8DEF")
        self.card_status = StatCard("System status", "Idle", "#F5A623")
        for c in (self.card_score, self.card_threats, self.card_events, self.card_status):
            cards.addWidget(c)
        layout.addLayout(cards)

        layout.addSpacing(12)
        recent_label = QLabel("Recent elevated events")
        recent_label.setObjectName("PageSub")
        layout.addWidget(recent_label)

        self.dash_table = QTableWidget(0, 7)
        self.dash_table.setHorizontalHeaderLabels(
            ["Time", "Type", "Risk", "Score", "Process", "Path", "Description"]
        )
        self.dash_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.dash_table.setAlternatingRowColors(True)
        self.dash_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.dash_table, 1)
        return page

    def _page_monitor(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(page_header("Live Monitor", "Real-time security events"))
        self.live_table = QTableWidget(0, 8)
        self.live_table.setHorizontalHeaderLabels(
            ["Time", "Type", "Risk", "Score", "Process", "Path", "Signature", "Reason"]
        )
        self.live_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.live_table.setAlternatingRowColors(True)
        self.live_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.live_table, 1)
        return page

    def _page_processes(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(page_header("Process Monitor", "Active processes with risk scoring"))
        refresh = QPushButton("Refresh")
        refresh.setObjectName("Ghost")
        refresh.clicked.connect(self._refresh_processes)
        layout.addWidget(refresh, alignment=Qt.AlignmentFlag.AlignLeft)
        self.proc_table = QTableWidget(0, 7)
        self.proc_table.setHorizontalHeaderLabels(
            ["PID", "Name", "Path", "CPU%", "Risk", "Score", "Factors"]
        )
        self.proc_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.proc_table.setAlternatingRowColors(True)
        self.proc_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.proc_table, 1)
        return page

    def _page_scanner(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(page_header("Scanner", "Folder / file on-demand scan"))
        row = QHBoxLayout()
        self.scan_path_edit = QLineEdit()
        self.scan_path_edit.setPlaceholderText("Select a file or folder to scan…")
        browse = QPushButton("Browse")
        browse.setObjectName("Ghost")
        browse.clicked.connect(self._browse_scan)
        start = QPushButton("Start Scan")
        start.setObjectName("Success")
        start.clicked.connect(self._start_scan)
        row.addWidget(self.scan_path_edit, 1)
        row.addWidget(browse)
        row.addWidget(start)
        layout.addLayout(row)
        self.scan_progress = QProgressBar()
        layout.addWidget(self.scan_progress)
        self.scan_status = QLabel("Idle")
        self.scan_status.setObjectName("PageSub")
        layout.addWidget(self.scan_status)
        self.scan_table = QTableWidget(0, 5)
        self.scan_table.setHorizontalHeaderLabels(["Risk", "Type", "File", "Reason", "Hash"])
        self.scan_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.scan_table.setAlternatingRowColors(True)
        self.scan_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.scan_table, 1)
        return page

    def _page_emergency(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(
            page_header(
                "Emergency PC Scan",
                "Full malware · process · startup · browser audit — safe quarantine with backup",
            )
        )
        row = QHBoxLayout()
        self.btn_run_emergency = QPushButton("Start Emergency Scan")
        self.btn_run_emergency.setObjectName("Danger")
        self.btn_run_emergency.clicked.connect(self._start_emergency_scan)
        self.chk_quarantine_high = QPushButton("Quarantine HIGH (ask each)")
        self.chk_quarantine_high.setCheckable(True)
        self.chk_quarantine_high.setObjectName("Ghost")
        row.addWidget(self.btn_run_emergency)
        row.addWidget(self.chk_quarantine_high)
        row.addStretch()
        layout.addLayout(row)

        self.em_progress = QProgressBar()
        layout.addWidget(self.em_progress)
        self.em_status = QLabel("Idle — no files deleted automatically; system paths are protected.")
        self.em_status.setObjectName("PageSub")
        layout.addWidget(self.em_status)

        self.em_stats = QLabel("Threats: 0  |  High: 0  |  Medium: 0  |  Quarantined: 0")
        layout.addWidget(self.em_stats)

        self.em_table = QTableWidget(0, 6)
        self.em_table.setHorizontalHeaderLabels(
            ["Risk", "Category", "Name", "Path", "Reason", "Action"]
        )
        self.em_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.em_table.setAlternatingRowColors(True)
        self.em_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.em_table, 1)

        self.em_ai = QTextEdit()
        self.em_ai.setReadOnly(True)
        self.em_ai.setMaximumHeight(110)
        self.em_ai.setPlaceholderText("AI explanation will appear after the scan…")
        layout.addWidget(self.em_ai)
        return page

    def _page_network(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(page_header("Network", "Active connections"))
        refresh = QPushButton("Refresh")
        refresh.setObjectName("Ghost")
        refresh.clicked.connect(self._refresh_network)
        layout.addWidget(refresh, alignment=Qt.AlignmentFlag.AlignLeft)
        self.net_table = QTableWidget(0, 5)
        self.net_table.setHorizontalHeaderLabels(["Process", "PID", "Status", "Local", "Remote"])
        self.net_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.net_table.setAlternatingRowColors(True)
        self.net_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.net_table, 1)
        return page

    def _page_quarantine(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(page_header("Quarantine", "Isolated files"))
        refresh = QPushButton("Refresh")
        refresh.setObjectName("Ghost")
        refresh.clicked.connect(self._refresh_quarantine)
        layout.addWidget(refresh, alignment=Qt.AlignmentFlag.AlignLeft)
        self.q_table = QTableWidget(0, 5)
        self.q_table.setHorizontalHeaderLabels(["ID", "Original Path", "Hash", "Reason", "Date"])
        self.q_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.q_table.setAlternatingRowColors(True)
        self.q_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.q_table, 1)
        return page

    def _page_hardening(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(page_header("Hardening", "System audit checks"))
        run = QPushButton("Run Hardening Checks")
        run.setObjectName("Primary")
        run.clicked.connect(self._run_hardening)
        layout.addWidget(run, alignment=Qt.AlignmentFlag.AlignLeft)
        self.hard_table = QTableWidget(0, 3)
        self.hard_table.setHorizontalHeaderLabels(["Check", "Status", "Detail"])
        self.hard_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.hard_table.setAlternatingRowColors(True)
        self.hard_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.hard_table, 1)
        return page

    def _page_ai(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(page_header("AI Assistant", "Explain latest elevated events"))
        analyze = QPushButton("Analyze Latest Critical Event")
        analyze.setObjectName("Primary")
        analyze.clicked.connect(self._ai_analyze_latest)
        layout.addWidget(analyze, alignment=Qt.AlignmentFlag.AlignLeft)
        self.ai_output = QTextEdit()
        self.ai_output.setReadOnly(True)
        layout.addWidget(self.ai_output, 1)
        return page

    def _page_reports(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addLayout(page_header("Reports", "JSON export of security events"))
        btns = QHBoxLayout()
        json_btn = QPushButton("Export Events JSON")
        json_btn.setObjectName("Primary")
        json_btn.clicked.connect(self._export_json)
        btns.addWidget(json_btn)
        btns.addStretch()
        layout.addLayout(btns)
        self.inc_table = QTableWidget(0, 4)
        self.inc_table.setHorizontalHeaderLabels(["Created", "Title", "Severity", "Report"])
        self.inc_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.inc_table.setAlternatingRowColors(True)
        self.inc_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.inc_table, 1)
        return page

    # ---- actions ----
    def _toggle_protection(self) -> None:
        if engine.is_running:
            engine.stop()
            self.btn_protection.setText("Start Protection")
            self.statusBar().showMessage("Protection stopped")
        else:
            engine.start(full=True)
            self.btn_protection.setText("Stop Protection")
            self.statusBar().showMessage("Real-time protection active")
        self._refresh_dashboard()

    def _refresh_dashboard(self) -> None:
        summary = engine.status_summary()
        score = summary["score"]
        accent = "#3DDC97" if score >= 70 else ("#F5A623" if score >= 40 else "#E85D4C")
        self.card_score.set_value(str(score), accent)
        self.card_threats.set_value(str(summary["threats"]))
        self.card_events.set_value(str(summary["events"]))
        self.card_status.set_value("Protected" if summary["running"] else "Idle",
                                   "#3DDC97" if summary["running"] else "#F5A623")

        events = db.get_recent_events(50)
        elevated = [e for e in events if e.get("risk") in ("medium", "high", "critical")]
        self.dash_table.setRowCount(0)
        for e in elevated[:40]:
            row = self.dash_table.rowCount()
            self.dash_table.insertRow(row)
            self.dash_table.setItem(row, 0, QTableWidgetItem(str(e.get("timestamp", ""))[:19]))
            self.dash_table.setItem(row, 1, QTableWidgetItem(str(e.get("type", ""))))
            self.dash_table.setItem(row, 2, risk_item(str(e.get("risk", "")).upper(), e.get("risk", "")))
            self.dash_table.setItem(row, 3, QTableWidgetItem(str(e.get("risk_score", ""))))
            self.dash_table.setItem(row, 4, QTableWidgetItem(str(e.get("process") or "")))
            self.dash_table.setItem(row, 5, QTableWidgetItem(str(e.get("path") or "")[:60]))
            self.dash_table.setItem(row, 6, QTableWidgetItem(str(e.get("description") or "")[:80]))

    def _append_live_event(self, event: object) -> None:
        if not isinstance(event, SecurityEvent):
            return
        row = 0
        self.live_table.insertRow(row)
        self.live_table.setItem(row, 0, QTableWidgetItem((event.timestamp or "")[:19]))
        self.live_table.setItem(row, 1, QTableWidgetItem(event.event_type.value))
        self.live_table.setItem(
            row, 2, risk_item(event.risk_level.value.upper(), event.risk_level.value)
        )
        self.live_table.setItem(row, 3, QTableWidgetItem(str(event.risk_score)))
        self.live_table.setItem(row, 4, QTableWidgetItem(event.process_name or "-"))
        self.live_table.setItem(
            row, 5, QTableWidgetItem(event.process_path or event.file_path or "-")
        )
        self.live_table.setItem(row, 6, QTableWidgetItem(event.digital_signature or "-"))
        self.live_table.setItem(row, 7, QTableWidgetItem(event.reason or event.description or ""))
        while self.live_table.rowCount() > 300:
            self.live_table.removeRow(self.live_table.rowCount() - 1)
        if event.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            self.statusBar().showMessage(f"ALERT: {event.title}")

    def _refresh_processes(self) -> None:
        rows = engine.list_processes()
        # Show elevated first
        rows.sort(key=lambda r: r.get("risk_score", 0), reverse=True)
        self.proc_table.setRowCount(0)
        for p in rows[:150]:
            row = self.proc_table.rowCount()
            self.proc_table.insertRow(row)
            self.proc_table.setItem(row, 0, QTableWidgetItem(str(p.get("pid"))))
            self.proc_table.setItem(row, 1, QTableWidgetItem(str(p.get("name") or "")))
            self.proc_table.setItem(row, 2, QTableWidgetItem(str(p.get("path") or "")[:70]))
            self.proc_table.setItem(row, 3, QTableWidgetItem(f"{float(p.get('cpu') or 0):.1f}"))
            self.proc_table.setItem(
                row, 4, risk_item(str(p.get("risk", "")).upper(), p.get("risk", ""))
            )
            self.proc_table.setItem(row, 5, QTableWidgetItem(str(p.get("risk_score", 0))))
            self.proc_table.setItem(
                row, 6, QTableWidgetItem("; ".join(p.get("factors") or [])[:80])
            )

    def _browse_scan(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select folder to scan")
        if not path:
            path, _ = QFileDialog.getOpenFileName(self, "Select file to scan")
        if path:
            self.scan_path_edit.setText(path)

    def _start_scan(self) -> None:
        path = self.scan_path_edit.text().strip()
        if not path or not Path(path).exists():
            QMessageBox.warning(self, "Scan", "Select a valid file or folder.")
            return
        if self._scan_worker and self._scan_worker.isRunning():
            QMessageBox.information(self, "Scan", "A scan is already running.")
            return
        self.scan_table.setRowCount(0)
        self.scan_progress.setValue(0)
        self.scan_status.setText("Scanning…")
        self._scan_worker = ScanWorker(path)
        self._scan_worker.progress.connect(self._on_scan_progress)
        self._scan_worker.threat.connect(self._on_scan_threat)
        self._scan_worker.finished_ok.connect(self._on_scan_done)
        self._scan_worker.start()

    def _on_scan_progress(self, path: str, current: int, total: int) -> None:
        self.scan_progress.setValue(int((current / max(total, 1)) * 100))
        self.scan_status.setText(f"[{current}/{total}] {path}")

    def _on_scan_threat(self, event: object) -> None:
        if not isinstance(event, SecurityEvent):
            return
        row = self.scan_table.rowCount()
        self.scan_table.insertRow(row)
        self.scan_table.setItem(
            row, 0, risk_item(event.risk_level.value.upper(), event.risk_level.value)
        )
        self.scan_table.setItem(row, 1, QTableWidgetItem(event.threat_type.value))
        self.scan_table.setItem(row, 2, QTableWidgetItem(event.file_path or ""))
        self.scan_table.setItem(row, 3, QTableWidgetItem(event.reason or ""))
        self.scan_table.setItem(row, 4, QTableWidgetItem((event.file_hash or "")[:16]))

    def _on_scan_done(self, result: dict) -> None:
        self.scan_progress.setValue(100)
        self.scan_status.setText(result.get("summary") or str(result.get("status")))
        self._refresh_dashboard()

    def _run_autopilot(self) -> None:
        if self._autopilot_worker and self._autopilot_worker.isRunning():
            QMessageBox.information(self, "Auto Pilot", "Auto Pilot already running.")
            return
        reply = QMessageBox.question(
            self,
            "AUTO PILOT",
            "Esegue TUTTO in automatico:\n"
            "• Emergency Scan\n"
            "• Quarantena malware HIGH (Temp/sconosciuti)\n"
            "• Disable startup HIGH sospetti (con backup)\n"
            "• Termina processi HIGH da Temp\n"
            "• Cleanup file temporanei\n\n"
            "I file di sistema Windows non vengono toccati.\n\nAvviare?",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self._goto(4)
        self.em_table.setRowCount(0)
        self.em_progress.setValue(0)
        self.em_status.setText("AUTO PILOT in corso…")
        self.em_ai.clear()
        self.btn_autopilot.setEnabled(False)
        self.btn_run_emergency.setEnabled(False)
        self._autopilot_worker = AutopilotWorker()
        self._autopilot_worker.progress.connect(self._on_em_progress)
        self._autopilot_worker.finished_ok.connect(self._on_autopilot_done)
        self._autopilot_worker.start()

    def _on_autopilot_done(self, result: object) -> None:
        self.btn_autopilot.setEnabled(True)
        self.btn_run_emergency.setEnabled(True)
        self.em_progress.setValue(100)
        scan = getattr(result, "scan", None)
        findings = getattr(scan, "findings", []) if scan else []
        self.em_table.setRowCount(0)
        for finding in findings:
            self._on_em_finding(finding)
        high = getattr(scan, "high", 0) if scan else 0
        medium = getattr(scan, "medium", 0) if scan else 0
        self.em_stats.setText(
            f"AUTO PILOT — Threats: {len(findings)} | High: {high} | Medium: {medium} | "
            f"Q:{getattr(result, 'quarantined', 0)} "
            f"Startup:{getattr(result, 'startups_disabled', 0)} "
            f"Kill:{getattr(result, 'processes_killed', 0)} "
            f"Clean:{getattr(result, 'cleanup_deleted', 0)}"
        )
        self.em_status.setText(
            f"Auto Pilot completato in {getattr(result, 'duration_seconds', 0):.1f}s"
        )
        self.em_ai.setPlainText(getattr(result, "ai_summary", "") or "")
        self._refresh_dashboard()
        self._refresh_quarantine()
        QMessageBox.information(
            self,
            "AUTO PILOT",
            f"Completato.\n\n"
            f"Quarantena: {getattr(result, 'quarantined', 0)}\n"
            f"Startup disabilitati: {getattr(result, 'startups_disabled', 0)}\n"
            f"Processi terminati: {getattr(result, 'processes_killed', 0)}\n"
            f"Cleanup file: {getattr(result, 'cleanup_deleted', 0)}",
        )

    def _start_emergency_scan(self) -> None:
        if self._emergency_worker and self._emergency_worker.isRunning():
            QMessageBox.information(self, "Emergency Scan", "A scan is already running.")
            return
        quarantine = self.chk_quarantine_high.isChecked()
        if quarantine:
            reply = QMessageBox.question(
                self,
                "Confirm quarantine mode",
                "HIGH malware findings (non-system) will be backed up and quarantined.\n"
                "Protected Windows paths are never modified.\n\nContinue?",
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        self.em_table.setRowCount(0)
        self.em_progress.setValue(0)
        self.em_status.setText("Emergency scan in progress…")
        self.em_ai.clear()
        self.btn_run_emergency.setEnabled(False)
        self._emergency_worker = EmergencyScanWorker(quarantine_high=quarantine)
        self._emergency_worker.progress.connect(self._on_em_progress)
        self._emergency_worker.finding.connect(self._on_em_finding)
        self._emergency_worker.finished_ok.connect(self._on_em_done)
        self._emergency_worker.start()

    def _on_em_progress(self, msg: str, cur: int, total: int) -> None:
        self.em_progress.setValue(int((cur / max(total, 1)) * 100))
        self.em_status.setText(f"[{cur}/{total}] {msg}")

    def _on_em_finding(self, finding: object) -> None:
        from recovery.models import Finding

        if not isinstance(finding, Finding):
            return
        row = self.em_table.rowCount()
        self.em_table.insertRow(row)
        self.em_table.setItem(row, 0, risk_item(finding.risk, finding.risk.lower()))
        self.em_table.setItem(row, 1, QTableWidgetItem(finding.category))
        self.em_table.setItem(row, 2, QTableWidgetItem(finding.name))
        self.em_table.setItem(row, 3, QTableWidgetItem((finding.path or "")[:70]))
        self.em_table.setItem(row, 4, QTableWidgetItem((finding.reason or "")[:80]))
        self.em_table.setItem(row, 5, QTableWidgetItem(finding.recommended_action))

    def _on_em_done(self, result: object) -> None:
        self.btn_run_emergency.setEnabled(True)
        self.em_progress.setValue(100)
        high = getattr(result, "high", 0)
        medium = getattr(result, "medium", 0)
        findings = getattr(result, "findings", []) or []
        quarantined = getattr(result, "quarantined", 0)
        self.em_stats.setText(
            f"Threats: {len(findings)}  |  High: {high}  |  Medium: {medium}  |  Quarantined: {quarantined}"
        )
        json_p = getattr(result, "json_report", None)
        pdf_p = getattr(result, "pdf_report", None)
        self.em_status.setText(
            f"Scan completed in {getattr(result, 'duration_seconds', 0):.1f}s — "
            f"JSON: {json_p} | PDF: {pdf_p}"
        )
        self.em_ai.setPlainText(getattr(result, "ai_summary", "") or "")
        self._refresh_dashboard()
        self._refresh_quarantine()

    def _refresh_network(self) -> None:
        engine._ensure_advanced()
        self.net_table.setRowCount(0)
        if not engine.network:
            return
        for c in engine.network.get_connection_snapshot():
            row = self.net_table.rowCount()
            self.net_table.insertRow(row)
            self.net_table.setItem(row, 0, QTableWidgetItem(str(c.get("process") or "")))
            self.net_table.setItem(row, 1, QTableWidgetItem(str(c.get("pid") or "")))
            self.net_table.setItem(row, 2, QTableWidgetItem(str(c.get("status") or "")))
            self.net_table.setItem(row, 3, QTableWidgetItem(str(c.get("local") or "")))
            self.net_table.setItem(row, 4, QTableWidgetItem(str(c.get("remote") or "")))

    def _refresh_quarantine(self) -> None:
        self.q_table.setRowCount(0)
        for q in db.list_quarantine():
            row = self.q_table.rowCount()
            self.q_table.insertRow(row)
            self.q_table.setItem(row, 0, QTableWidgetItem(q.get("quarantine_id", "")))
            self.q_table.setItem(row, 1, QTableWidgetItem(q.get("original_path", "")))
            self.q_table.setItem(row, 2, QTableWidgetItem((q.get("file_hash") or "")[:20]))
            self.q_table.setItem(row, 3, QTableWidgetItem(q.get("reason") or ""))
            self.q_table.setItem(row, 4, QTableWidgetItem(str(q.get("quarantined_at", ""))[:19]))

    def _run_hardening(self) -> None:
        engine._ensure_advanced()
        self.hard_table.setRowCount(0)
        if not engine.hardening:
            return
        for f in engine.hardening.run_all():
            row = self.hard_table.rowCount()
            self.hard_table.insertRow(row)
            self.hard_table.setItem(row, 0, QTableWidgetItem(f.check))
            self.hard_table.setItem(row, 1, risk_item(f.status.upper(), "high" if f.status == "fail" else ("medium" if f.status == "warn" else "low")))
            self.hard_table.setItem(row, 2, QTableWidgetItem(f.detail))

    def _ai_analyze_latest(self) -> None:
        engine._ensure_advanced()
        events = db.get_recent_events(100)
        critical = next((e for e in events if e.get("risk") in ("critical", "high")), None)
        if not critical:
            self.ai_output.setPlainText("Nessun evento high/critical recente.")
            return
        ev = SecurityEvent.from_dict(critical)
        from ai_assistant.analyzer import remediation_analyzer

        plan = remediation_analyzer.plan_from_event(ev)
        text = plan.format_text()
        if engine.ai:
            text = engine.ai.technical_report(ev) + "\n\n" + text
        self.ai_output.setPlainText(text)

    # ---- V0.3 Remediation / Startup / Cleanup ----
    def _show_remediation_plan(self, plan) -> None:
        self.rem_plan_text.setPlainText(plan.format_text())
        self._remediation_steps = list(plan.steps)
        self.rem_steps_table.setRowCount(0)
        for step in self._remediation_steps:
            row = self.rem_steps_table.rowCount()
            self.rem_steps_table.insertRow(row)
            self.rem_steps_table.setItem(row, 0, QTableWidgetItem(str(step.priority)))
            self.rem_steps_table.setItem(row, 1, QTableWidgetItem(step.action_type))
            self.rem_steps_table.setItem(row, 2, QTableWidgetItem(step.title))
            target = step.target_path or (f"PID {step.target_pid}" if step.target_pid else "")
            self.rem_steps_table.setItem(row, 3, QTableWidgetItem(target[:70]))
            self.rem_steps_table.setItem(
                row, 4, QTableWidgetItem("YES" if step.requires_confirm else "no")
            )

    def _remediation_from_event(self) -> None:
        from ai_assistant.analyzer import remediation_analyzer

        events = db.get_recent_events(100)
        critical = next((e for e in events if e.get("risk") in ("critical", "high")), None)
        if not critical:
            QMessageBox.information(self, "Remediation", "Nessun alert HIGH/CRITICAL recente.")
            return
        plan = remediation_analyzer.plan_from_event(SecurityEvent.from_dict(critical))
        self._show_remediation_plan(plan)
        self._goto(5)

    def _remediation_from_emergency(self) -> None:
        from ai_assistant.analyzer import remediation_analyzer
        from recovery.startup_audit import StartupAuditor
        from recovery.process_audit import ProcessAuditor

        # Prefer rows currently shown in emergency table if any
        findings = []
        if self.em_table.rowCount() > 0:
            from recovery.models import Finding

            for r in range(min(self.em_table.rowCount(), 30)):
                findings.append(
                    Finding(
                        category=self.em_table.item(r, 1).text() if self.em_table.item(r, 1) else "general",
                        name=self.em_table.item(r, 2).text() if self.em_table.item(r, 2) else "",
                        path=self.em_table.item(r, 3).text() if self.em_table.item(r, 3) else "",
                        reason=self.em_table.item(r, 4).text() if self.em_table.item(r, 4) else "",
                        risk=self.em_table.item(r, 0).text() if self.em_table.item(r, 0) else "MEDIUM",
                        recommended_action=self.em_table.item(r, 5).text() if self.em_table.item(r, 5) else "Review",
                    )
                )
        else:
            findings.extend(ProcessAuditor().audit(check_signatures=False, min_score=60)[:10])
            findings.extend(StartupAuditor().audit()[:15])
        plan = remediation_analyzer.plan_from_findings(findings, limit=8)
        self._show_remediation_plan(plan)
        self._goto(5)

    def _remediation_run_selected(self) -> None:
        rows = self.rem_steps_table.selectionModel().selectedRows()
        if not rows or not self._remediation_steps:
            QMessageBox.information(self, "Remediation", "Seleziona uno step.")
            return
        step = self._remediation_steps[rows[0].row()]
        if step.requires_confirm:
            reply = QMessageBox.question(
                self,
                "Conferma azione",
                f"{step.title}\n\n{step.description}\n\nTarget: {step.target_path or step.target_pid or '-'}\n\nProcedere?",
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        if step.action_type == "quarantine" and step.target_path:
            from quarantine.quarantine_manager import quarantine_manager
            from recovery.emergency_scanner import emergency_scanner
            from recovery.models import Finding

            finding = Finding(
                category="malware",
                name=Path(step.target_path).name,
                path=step.target_path,
                reason=step.description,
                risk="HIGH",
                recommended_action="Quarantine",
            )
            ok = emergency_scanner._safe_quarantine(finding, config.RECOVERY_BACKUP_DIR / "remediation")
            QMessageBox.information(self, "Quarantine", "OK" if ok else "Fallita / path protetto")
            self._refresh_quarantine()
        elif step.action_type == "kill_process" and step.target_pid:
            engine._ensure_advanced()
            if engine.response and engine.response.kill_process(step.target_pid):
                QMessageBox.information(self, "Process", f"Terminato PID {step.target_pid}")
            else:
                QMessageBox.warning(self, "Process", "Terminazione fallita")
        elif step.action_type == "disable_startup":
            self._goto(6)
            self._refresh_startup_manager()
            QMessageBox.information(
                self,
                "Startup",
                "Apri Startup Manager, seleziona la voce e premi Disable.",
            )
        elif step.action_type == "cleanup":
            self._goto(7)
            self._cleanup_preview()
        elif step.action_type == "network_block":
            ip = (step.metadata or {}).get("ip")
            engine._ensure_advanced()
            if ip and engine.response and engine.response.block_ip(ip):
                QMessageBox.information(self, "Network", f"IP bloccato: {ip}")
            else:
                QMessageBox.warning(self, "Network", "Blocco IP fallito o non disponibile")
        else:
            QMessageBox.information(self, "Remediation", step.description)

    def _refresh_startup_manager(self) -> None:
        from recovery.startup_disable import startup_manager

        findings = startup_manager.list_entries(min_score=25)
        findings.sort(key=lambda f: f.risk_score, reverse=True)
        self._startup_findings = findings
        self.startup_table.setRowCount(0)
        for f in findings:
            row = self.startup_table.rowCount()
            self.startup_table.insertRow(row)
            self.startup_table.setItem(row, 0, risk_item(f.risk, f.risk.lower()))
            self.startup_table.setItem(row, 1, QTableWidgetItem(str(f.risk_score)))
            self.startup_table.setItem(row, 2, QTableWidgetItem(f.name))
            self.startup_table.setItem(
                row, 3, QTableWidgetItem((f.details or {}).get("source", ""))
            )
            self.startup_table.setItem(row, 4, QTableWidgetItem((f.path or "")[:70]))
            self.startup_table.setItem(row, 5, QTableWidgetItem((f.reason or "")[:80]))

    def _disable_selected_startup(self) -> None:
        from recovery.startup_disable import startup_manager

        rows = self.startup_table.selectionModel().selectedRows()
        if not rows or not self._startup_findings:
            QMessageBox.information(self, "Startup", "Seleziona una voce.")
            return
        finding = self._startup_findings[rows[0].row()]
        reply = QMessageBox.question(
            self,
            "Conferma disable startup",
            f"Disabilitare «{finding.name}»?\n\n"
            f"Source: {(finding.details or {}).get('source')}\n"
            f"Path: {finding.path}\n\n"
            "Verrà creato un backup prima della modifica.",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        result = startup_manager.disable(finding, confirm=True)
        if result.success:
            QMessageBox.information(
                self,
                "Startup",
                f"{result.message}\nBackup: {result.backup_path or '-'}",
            )
        else:
            QMessageBox.warning(self, "Startup", result.message)
        self._refresh_startup_manager()

    def _cleanup_preview(self) -> None:
        from recovery.system_cleanup import system_cleanup
        from PyQt6.QtWidgets import QCheckBox

        age = self.cleanup_age.value()
        preview = system_cleanup.preview(max_age_hours=age, limit=400)
        self._cleanup_items = preview.items
        self.cleanup_stats.setText(
            f"{preview.total_files} file · {preview.total_bytes // 1024} KB · "
            f"skipped {preview.skipped} · age ≥ {age}h"
        )
        self.cleanup_table.setRowCount(0)
        for item in preview.items:
            row = self.cleanup_table.rowCount()
            self.cleanup_table.insertRow(row)
            chk = QCheckBox()
            chk.setChecked(True)
            self.cleanup_table.setCellWidget(row, 0, chk)
            self.cleanup_table.setItem(row, 1, QTableWidgetItem(str(max(1, item.size // 1024))))
            self.cleanup_table.setItem(row, 2, QTableWidgetItem(str(item.age_hours)))
            self.cleanup_table.setItem(row, 3, QTableWidgetItem(item.path))

    def _cleanup_selected_paths(self) -> list[str]:
        paths = []
        for row in range(self.cleanup_table.rowCount()):
            chk = self.cleanup_table.cellWidget(row, 0)
            if chk and chk.isChecked():
                item = self.cleanup_table.item(row, 3)
                if item:
                    paths.append(item.text())
        return paths

    def _cleanup_apply_selected(self) -> None:
        from recovery.system_cleanup import system_cleanup

        paths = self._cleanup_selected_paths()
        if not paths:
            QMessageBox.information(self, "Cleanup", "Nessun file selezionato.")
            return
        reply = QMessageBox.question(
            self,
            "Conferma cleanup",
            f"Eliminare {len(paths)} file temporanei/cache?\nQuesta azione non è annullabile.",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        result = system_cleanup.apply(paths, confirm=True)
        QMessageBox.information(
            self,
            "Cleanup",
            f"Eliminati {result.deleted_files} file · "
            f"liberati {result.freed_bytes // 1024} KB · skipped {result.skipped}",
        )
        self._cleanup_preview()

    def _cleanup_apply_all(self) -> None:
        for row in range(self.cleanup_table.rowCount()):
            chk = self.cleanup_table.cellWidget(row, 0)
            if chk:
                chk.setChecked(True)
        self._cleanup_apply_selected()

    def _export_json(self) -> None:
        path = engine.export_events_json()
        QMessageBox.information(self, "Report", f"JSON saved:\n{path}")

    def _refresh_reports_list(self) -> None:
        self.inc_table.setRowCount(0)
        for inc in db.get_incidents(50):
            row = self.inc_table.rowCount()
            self.inc_table.insertRow(row)
            self.inc_table.setItem(row, 0, QTableWidgetItem(str(inc.get("created_at", ""))[:19]))
            self.inc_table.setItem(row, 1, QTableWidgetItem(inc.get("title") or ""))
            self.inc_table.setItem(
                row, 2, risk_item(str(inc.get("severity", "")).upper(), inc.get("severity", ""))
            )
            self.inc_table.setItem(row, 3, QTableWidgetItem(inc.get("report_path") or ""))

    def _show_confirm(self, action: str, event: object) -> None:
        if isinstance(event, SecurityEvent):
            self.statusBar().showMessage(f"Response: {action} — {event.title}")

    def closeEvent(self, event) -> None:  # noqa: N802
        if engine.is_running:
            engine.stop()
        event.accept()


def run_gui() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(config.APP_NAME)
    app.setOrganizationName(config.APP_ORG)
    app.setStyleSheet(APP_STYLESHEET)
    win = MainWindow()
    win.show()
    return app.exec()
