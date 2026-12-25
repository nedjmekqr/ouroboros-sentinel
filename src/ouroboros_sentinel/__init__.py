"""Ouroboros Sentinel — Zero-Simulation Base Mainnet (8453) Oracle & Audit Gateway."""

from .auditor.engine import OuroborosAuditor
from .config import Settings
from .governor.base_rpc import OuroborosGovernor
from .models import AuditFinding, AuditReport
from .oracle.eip712 import OuroborosEIP712Oracle

__version__ = "2.1.0"

__all__ = [
    "AuditFinding",
    "AuditReport",
    "OuroborosAuditor",
    "OuroborosEIP712Oracle",
    "OuroborosGovernor",
    "Settings",
    "__version__",
]
