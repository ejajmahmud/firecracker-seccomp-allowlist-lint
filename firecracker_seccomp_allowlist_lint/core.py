"""Core OCI and Firecracker seccomp syscall allowlist auditor."""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

DANGEROUS_SYSCALLS: Dict[str, Tuple[str, str]] = {
    "ptrace": ("critical", "Allows process memory inspection and code injection across processes"),
    "process_vm_readv": ("high", "Permits reading arbitrary memory of sibling processes"),
    "process_vm_writev": ("critical", "Permits writing arbitrary memory of sibling processes"),
    "bpf": ("critical", "Allows loading eBPF programs into the kernel"),
    "kexec_load": ("critical", "Allows loading a new kernel image"),
    "kexec_file_load": ("critical", "Allows loading a new kernel image via fd"),
    "init_module": ("critical", "Permits loading arbitrary kernel modules"),
    "finit_module": ("critical", "Permits loading arbitrary kernel modules from fd"),
    "delete_module": ("high", "Permits unloading kernel modules"),
    "open_by_handle_at": ("critical", "Classic container escape primitive via host filesystem handles"),
    "unshare": ("high", "Allows creating new user/mount/net namespaces for privilege escalation"),
    "setns": ("high", "Allows joining existing kernel namespaces"),
    "mount": ("critical", "Allows mounting filesystems inside sandbox"),
    "umount2": ("high", "Allows unmounting filesystems"),
    "pivot_root": ("high", "Allows changing root filesystem"),
    "chroot": ("medium", "Allows changing root directory"),
    "perf_event_open": ("high", "Exposes kernel performance counters and side-channel primitives"),
    "userfaultfd": ("high", "Frequently abused in kernel use-after-free exploitation"),
    "ioperm": ("critical", "Grants direct I/O port access"),
    "iopl": ("critical", "Changes I/O privilege level"),
    "reboot": ("critical", "Allows rebooting host/VM"),
    "swapon": ("high", "Allows enabling swap devices"),
    "swapoff": ("high", "Allows disabling swap devices"),
    "keyctl": ("medium", "Exposes kernel keyring manipulation"),
}

ALLOW_ACTIONS = {"SCMP_ACT_ALLOW", "ALLOW"}
SAFE_DEFAULT_ACTIONS = {"SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_KILL_THREAD", "SCMP_ACT_TRAP", "ERRNO", "KILL", "TRAP"}
SEVERITY_SCORE = {"critical": 40, "high": 25, "medium": 10}


class SeccompAuditError(ValueError):
    """Raised when seccomp profile JSON is malformed."""


@dataclass(frozen=True)
class SeccompFinding:
    """Security finding for an exposed dangerous syscall or permissive default action."""

    code: str
    severity: str
    profile_section: str
    syscall: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "profile_section": self.profile_section,
            "syscall": self.syscall,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class SeccompAuditReport:
    """Complete seccomp compliance and risk report for OCI or Firecracker profiles."""

    format_detected: str
    compliant: bool
    risk_score: int
    exposed_dangerous_syscalls: Tuple[str, ...]
    findings: Tuple[SeccompFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "format_detected": self.format_detected,
            "compliant": self.compliant,
            "risk_score": self.risk_score,
            "exposed_dangerous_syscalls": list(self.exposed_dangerous_syscalls),
            "findings": [f.to_dict() for f in self.findings],
        }


def _norm_action(raw: Any) -> str:
    return str(raw or "").strip().upper()


def _audit_rule_list(
    section: str,
    default_action: str,
    rules: List[Tuple[str, str, bool]],
    allowed_overrides: set,
) -> List[SeccompFinding]:
    findings: List[SeccompFinding] = []
    if default_action not in SAFE_DEFAULT_ACTIONS:
        findings.append(
            SeccompFinding(
                code="PERMISSIVE_DEFAULT_ACTION",
                severity="critical",
                profile_section=section,
                syscall="*",
                message=f"Section '{section}' default action '{default_action}' is not deny-by-default",
                remediation="Set defaultAction/default_action to SCMP_ACT_ERRNO or Kill/Errno",
            )
        )

    for syscall_name, action, has_args in rules:
        sc = syscall_name.strip()
        if sc in allowed_overrides:
            continue
        if action in ALLOW_ACTIONS and sc in DANGEROUS_SYSCALLS:
            sev, why = DANGEROUS_SYSCALLS[sc]
            findings.append(
                SeccompFinding(
                    code="DANGEROUS_SYSCALL_ALLOWED",
                    severity=sev,
                    profile_section=section,
                    syscall=sc,
                    message=f"Dangerous syscall '{sc}' is allowed in '{section}': {why}",
                    remediation=f"Remove '{sc}' from allowlist or block with SCMP_ACT_ERRNO",
                )
            )
        elif action in ALLOW_ACTIONS and sc == "clone" and not has_args:
            findings.append(
                SeccompFinding(
                    code="UNCONSTRAINED_CLONE_SYSCALL",
                    severity="medium",
                    profile_section=section,
                    syscall="clone",
                    message=f"Syscall 'clone' in '{section}' has no arg constraint blocking CLONE_NEWUSER",
                    remediation="Restrict clone flags with seccomp args to disallow CLONE_NEWUSER",
                )
            )
    return findings


def _extract_oci_rules(profile: Dict[str, Any]) -> Tuple[str, List[Tuple[str, str, bool]]]:
    default_action = _norm_action(profile.get("defaultAction"))
    if not default_action:
        raise SeccompAuditError("OCI seccomp profile missing 'defaultAction'")
    syscalls = profile.get("syscalls", [])
    if not isinstance(syscalls, list):
        raise SeccompAuditError("OCI 'syscalls' must be a list")
    rules: List[Tuple[str, str, bool]] = []
    for idx, entry in enumerate(syscalls):
        if not isinstance(entry, dict):
            raise SeccompAuditError(f"OCI syscall rule at index {idx} must be an object")
        action = _norm_action(entry.get("action"))
        names = entry.get("names", [])
        if not isinstance(names, list):
            raise SeccompAuditError(f"OCI syscall rule at index {idx} 'names' must be a list")
        has_args = bool(entry.get("args"))
        for name in names:
            rules.append((str(name), action, has_args))
    return default_action, rules


def _extract_firecracker_sections(profile: Dict[str, Any]) -> List[Tuple[str, str, List[Tuple[str, str, bool]]]]:
    sections: List[Tuple[str, str, List[Tuple[str, str, bool]]]] = []
    for sec_name, block in sorted(profile.items()):
        if not isinstance(block, dict):
            continue
        if "default_action" not in block or "filter_action" not in block:
            continue
        default_act = _norm_action(block.get("default_action"))
        filter_act = _norm_action(block.get("filter_action"))
        raw_filters = block.get("filter", [])
        if not isinstance(raw_filters, list):
            raise SeccompAuditError(f"Firecracker section '{sec_name}' filter must be a list")
        rules: List[Tuple[str, str, bool]] = []
        for idx, item in enumerate(raw_filters):
            if not isinstance(item, dict) or "syscall" not in item:
                raise SeccompAuditError(f"Firecracker filter entry {idx} in '{sec_name}' missing 'syscall'")
            rules.append((str(item["syscall"]), filter_act, bool(item.get("args"))))
        sections.append((sec_name, default_act, rules))
    return sections


def audit_seccomp_profile(
    profile: Dict[str, Any],
    allowed_overrides: Optional[List[str]] = None,
) -> SeccompAuditReport:
    """Audit an OCI or Firecracker seccomp JSON profile for dangerous syscall exposure."""
    if not isinstance(profile, dict):
        raise SeccompAuditError("Seccomp profile must be a JSON object")
    overrides = set(str(x).strip() for x in (allowed_overrides or []))

    findings: List[SeccompFinding] = []
    if "defaultAction" in profile or "syscalls" in profile:
        fmt = "oci"
        default_action, rules = _extract_oci_rules(profile)
        findings.extend(_audit_rule_list("oci", default_action, rules, overrides))
    else:
        fc_sections = _extract_firecracker_sections(profile)
        if not fc_sections:
            raise SeccompAuditError("Unrecognized seccomp profile format (expected OCI or Firecracker JSON)")
        fmt = "firecracker"
        for sec_name, default_act, rules in fc_sections:
            findings.extend(_audit_rule_list(sec_name, default_act, rules, overrides))

    exposed = sorted({f.syscall for f in findings if f.syscall != "*"})
    score = min(100, sum(SEVERITY_SCORE.get(f.severity, 10) for f in findings))
    compliant = not any(f.severity in {"critical", "high"} for f in findings)
    return SeccompAuditReport(
        format_detected=fmt,
        compliant=compliant,
        risk_score=score,
        exposed_dangerous_syscalls=tuple(exposed),
        findings=tuple(findings),
    )
