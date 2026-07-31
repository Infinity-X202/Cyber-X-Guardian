"""Reusable dashboard widgets for Cyber X Guardian."""

from __future__ import annotations

from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QFrame,
    QLabel,
    QTableWidgetItem,
    QVBoxLayout,
)


def risk_item(text: str, risk: str) -> QTableWidgetItem:
    item = QTableWidgetItem(text)
    colors = {
        "info": "#5B8DEF",
        "low": "#3DDC97",
        "medium": "#F5A623",
        "high": "#E85D4C",
        "critical": "#C41E3A",
    }
    item.setForeground(QColor(colors.get((risk or "").lower(), "#E8EEF7")))
    return item


class StatCard(QFrame):
    """Dashboard metric card (Security Score, Threats, …)."""

    def __init__(self, title: str, value: str = "—", accent: str = "#3DDC97") -> None:
        super().__init__()
        self.setObjectName("Card")
        layout = QVBoxLayout(self)
        t = QLabel(title)
        t.setObjectName("CardTitle")
        self.value_label = QLabel(value)
        self.value_label.setObjectName("CardValue")
        self.set_value(value, accent)
        layout.addWidget(t)
        layout.addWidget(self.value_label)

    def set_value(self, value: str, accent: str | None = None) -> None:
        self.value_label.setText(str(value))
        if accent:
            self.value_label.setStyleSheet(
                f"color: {accent}; font-size: 28px; font-weight: 700;"
            )


def page_header(title: str, subtitle: str) -> QVBoxLayout:
    wrap = QVBoxLayout()
    t = QLabel(title)
    t.setObjectName("PageTitle")
    s = QLabel(subtitle)
    s.setObjectName("PageSub")
    wrap.addWidget(t)
    wrap.addWidget(s)
    return wrap
