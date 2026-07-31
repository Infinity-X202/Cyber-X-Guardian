"""Cyber X Guardian — PyQt6 security dashboard styles."""

APP_STYLESHEET = """
QWidget {
    background-color: #0A1628;
    color: #E8EEF7;
    font-family: "Segoe UI", "Cascadia Code", sans-serif;
    font-size: 13px;
}
QMainWindow, QDialog {
    background-color: #0A1628;
}
QFrame#SideNav {
    background-color: #07101C;
    border-right: 1px solid #1A2D45;
}
QLabel#Brand {
    color: #3DDC97;
    font-size: 18px;
    font-weight: 700;
    letter-spacing: 1px;
    padding: 16px 12px 4px 12px;
}
QLabel#BrandSub {
    color: #7A90A8;
    font-size: 11px;
    padding: 0 12px 16px 12px;
}
QPushButton.NavBtn {
    background: transparent;
    border: none;
    color: #A8BDD4;
    text-align: left;
    padding: 12px 18px;
    border-radius: 6px;
    font-size: 13px;
}
QPushButton.NavBtn:hover {
    background-color: #122033;
    color: #FFFFFF;
}
QPushButton.NavBtn:checked {
    background-color: #14324A;
    color: #3DDC97;
    font-weight: 600;
}
QFrame#Card {
    background-color: #0F1C2E;
    border: 1px solid #1E334D;
    border-radius: 10px;
}
QLabel#CardTitle {
    color: #7A90A8;
    font-size: 12px;
}
QLabel#CardValue {
    color: #FFFFFF;
    font-size: 28px;
    font-weight: 700;
}
QLabel#PageTitle {
    font-size: 22px;
    font-weight: 700;
    color: #FFFFFF;
}
QLabel#PageSub {
    color: #7A90A8;
    font-size: 12px;
}
QPushButton#Primary {
    background-color: #1F6FEB;
    color: white;
    border: none;
    border-radius: 6px;
    padding: 10px 18px;
    font-weight: 600;
}
QPushButton#Primary:hover {
    background-color: #388BFD;
}
QPushButton#Danger {
    background-color: #C41E3A;
    color: white;
    border: none;
    border-radius: 6px;
    padding: 10px 18px;
    font-weight: 600;
}
QPushButton#Danger:hover {
    background-color: #E85D4C;
}
QPushButton#Success {
    background-color: #1A7F4B;
    color: white;
    border: none;
    border-radius: 6px;
    padding: 10px 18px;
    font-weight: 600;
}
QPushButton#Ghost {
    background-color: transparent;
    color: #A8BDD4;
    border: 1px solid #2A415C;
    border-radius: 6px;
    padding: 8px 14px;
}
QPushButton#Ghost:hover {
    border-color: #3DDC97;
    color: #3DDC97;
}
QTableWidget {
    background-color: #0F1C2E;
    alternate-background-color: #122033;
    border: 1px solid #1E334D;
    border-radius: 8px;
    gridline-color: #1E334D;
    selection-background-color: #14324A;
}
QHeaderView::section {
    background-color: #07101C;
    color: #7A90A8;
    padding: 8px;
    border: none;
    border-bottom: 1px solid #1E334D;
    font-weight: 600;
}
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox {
    background-color: #0F1C2E;
    border: 1px solid #1E334D;
    border-radius: 6px;
    padding: 8px;
    color: #E8EEF7;
    selection-background-color: #1F6FEB;
}
QProgressBar {
    background-color: #122033;
    border: 1px solid #1E334D;
    border-radius: 6px;
    text-align: center;
    color: #E8EEF7;
    height: 18px;
}
QProgressBar::chunk {
    background-color: #3DDC97;
    border-radius: 5px;
}
QTabWidget::pane {
    border: 1px solid #1E334D;
    border-radius: 8px;
    background: #0F1C2E;
}
QTabBar::tab {
    background: #07101C;
    color: #7A90A8;
    padding: 8px 16px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 2px;
}
QTabBar::tab:selected {
    background: #0F1C2E;
    color: #3DDC97;
}
QScrollBar:vertical {
    background: #0A1628;
    width: 10px;
    margin: 0;
}
QScrollBar::handle:vertical {
    background: #2A415C;
    border-radius: 5px;
    min-height: 30px;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}
QStatusBar {
    background: #07101C;
    color: #7A90A8;
    border-top: 1px solid #1A2D45;
}
"""
