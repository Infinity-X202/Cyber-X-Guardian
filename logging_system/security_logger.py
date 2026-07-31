"""
Compatibility shim — prefer ``core.logger``.
"""

from core.logger import setup_logging, security_logger, SecurityLogger

__all__ = ["setup_logging", "security_logger", "SecurityLogger"]
