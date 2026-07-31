"""
V0.3 GUI pages: Guided Remediation, Startup Manager, Cleanup Wizard.
Imported and attached by dashboard.gui.MainWindow.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Optional

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
    QSpinBox,
)

from dashboard.widgets import page_header, risk_item

if TYPE_CHECKING:
    from dashboard.gui import MainWindow


def build_remediation_page(win: "MainWindow") -> QWidget:
    page = QWidget()
    layout = QVBoxLayout(page)
    layout.setContentsMargins(24, 24, 24, 24)
    layout.addLayout(
        page_header(
            "AI Remediation Guidata",
            "Spiega gli alert e propone azioni step-by-step con conferma",
        )
    )
    row = QHBoxLayout()
    btn_event = QPushButton("Piano da ultimo alert HIGH")
    btn_event.setObjectName("Primary")
    btn_event.clicked.connect(win._remediation_from_event)
    btn_scan = QPushButton("Piano da Emergency findings")
    btn_scan.setObjectName("Success")
    btn_scan.clicked.connect(win._remediation_from_emergency)
    row.addWidget(btn_event)
    row.addWidget(btn_scan)
    row.addStretch()
    layout.addLayout(row)

    win.rem_plan_text = QTextEdit()
    win.rem_plan_text.setReadOnly(True)
    win.rem_plan_text.setPlaceholderText("Il piano di remediation apparirà qui…")
    layout.addWidget(win.rem_plan_text, 1)

    win.rem_steps_table = QTableWidget(0, 5)
    win.rem_steps_table.setHorizontalHeaderLabels(
        ["Priority", "Action", "Title", "Target", "Confirm?"]
    )
    win.rem_steps_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    win.rem_steps_table.setAlternatingRowColors(True)
    win.rem_steps_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    win.rem_steps_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    layout.addWidget(win.rem_steps_table, 1)

    act = QHBoxLayout()
    btn_run = QPushButton("Esegui step selezionato")
    btn_run.setObjectName("Danger")
    btn_run.clicked.connect(win._remediation_run_selected)
    act.addWidget(btn_run)
    act.addStretch()
    layout.addLayout(act)
    win._remediation_steps = []
    return page


def build_startup_page(win: "MainWindow") -> QWidget:
    page = QWidget()
    layout = QVBoxLayout(page)
    layout.setContentsMargins(24, 24, 24, 24)
    layout.addLayout(
        page_header(
            "Startup Manager",
            "Audit persistence · disable con backup · conferma obbligatoria",
        )
    )
    row = QHBoxLayout()
    refresh = QPushButton("Refresh audit")
    refresh.setObjectName("Ghost")
    refresh.clicked.connect(win._refresh_startup_manager)
    disable = QPushButton("Disable selected (confirm)")
    disable.setObjectName("Danger")
    disable.clicked.connect(win._disable_selected_startup)
    row.addWidget(refresh)
    row.addWidget(disable)
    row.addStretch()
    layout.addLayout(row)

    win.startup_table = QTableWidget(0, 6)
    win.startup_table.setHorizontalHeaderLabels(
        ["Risk", "Score", "Name", "Source", "Path", "Reason"]
    )
    win.startup_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    win.startup_table.setAlternatingRowColors(True)
    win.startup_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    win.startup_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    layout.addWidget(win.startup_table, 1)
    win._startup_findings = []
    return page


def build_cleanup_page(win: "MainWindow") -> QWidget:
    page = QWidget()
    layout = QVBoxLayout(page)
    layout.setContentsMargins(24, 24, 24, 24)
    layout.addLayout(
        page_header(
            "Cleanup Wizard",
            "Anteprima file temporanei/cache · elimina solo dopo conferma",
        )
    )
    row = QHBoxLayout()
    row.addWidget(QLabel("Max age (hours):"))
    win.cleanup_age = QSpinBox()
    win.cleanup_age.setRange(1, 720)
    win.cleanup_age.setValue(72)
    row.addWidget(win.cleanup_age)
    preview = QPushButton("Generate preview")
    preview.setObjectName("Primary")
    preview.clicked.connect(win._cleanup_preview)
    apply_btn = QPushButton("Delete selected")
    apply_btn.setObjectName("Danger")
    apply_btn.clicked.connect(win._cleanup_apply_selected)
    apply_all = QPushButton("Delete all previewed")
    apply_all.setObjectName("Ghost")
    apply_all.clicked.connect(win._cleanup_apply_all)
    row.addWidget(preview)
    row.addWidget(apply_btn)
    row.addWidget(apply_all)
    row.addStretch()
    layout.addLayout(row)

    win.cleanup_stats = QLabel("Preview not generated yet.")
    win.cleanup_stats.setObjectName("PageSub")
    layout.addWidget(win.cleanup_stats)

    win.cleanup_table = QTableWidget(0, 4)
    win.cleanup_table.setHorizontalHeaderLabels(["Select", "Size (KB)", "Age (h)", "Path"])
    win.cleanup_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    win.cleanup_table.setAlternatingRowColors(True)
    win.cleanup_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    layout.addWidget(win.cleanup_table, 1)
    win._cleanup_items = []
    return page
