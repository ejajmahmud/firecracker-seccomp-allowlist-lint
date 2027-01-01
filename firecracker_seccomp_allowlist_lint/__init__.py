"""Seccomp syscall profile linter for OCI containers and Firecracker microVMs."""
from .core import (
    DANGEROUS_SYSCALLS,
    SeccompAuditError,
    SeccompAuditReport,
    SeccompFinding,
    audit_seccomp_profile,
)

__version__ = "0.1.0"
__all__ = [
    "DANGEROUS_SYSCALLS",
    "SeccompAuditError",
    "SeccompAuditReport",
    "SeccompFinding",
    "audit_seccomp_profile",
]
