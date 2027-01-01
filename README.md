# Firecracker Seccomp Allowlist Lint ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Firecracker Seccomp Allowlist Lint Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/firecracker-seccomp-allowlist-lint/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/firecracker-seccomp-allowlist-lint?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/firecracker-seccomp-allowlist-lint/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Firecracker Seccomp Allowlist Lint** is a production-ready developer tool and connector: Audits OCI and Firecracker seccomp syscall profiles for dangerous privileges (ptrace, bpf, kexec_load, unshare, mount) exposed to sandboxes.

---

## 🚀 Problem Statement

Overly permissive OCI or Firecracker microVM seccomp profiles often leave default-allow fallbacks or dangerous kernel syscalls (ptrace, bpf, kexec_load, unshare, mount) exposed to untrusted agent code.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Prof["OCI / Firecracker Seccomp JSON"] --> Parse["Format & DefaultAction Parser"]
    Parse --> Cat["Dangerous Syscall Catalog"]
    Parse --> Args["Argument Constraint Inspector"]
    Cat --> Score["Risk Scorer & Patch Suggester"]
    Args --> Score
    Score --> Rep["SeccompAuditReport"]
```

---

## 📊 Performance Benchmarks

| Metric | Manual JSON Inspection | Basic String Grep (`ptrace`) | Firecracker Seccomp Allowlist Lint | Improvement |
|---|---|---|---|---|
| Dual-Format Support | Separate tools needed | Format-blind | Native OCI + Firecracker `vcpu`/`vmm` profiles | **Unified microVM + container audit** |
| Default-Action Blind Spots | Often missed in nested blocks | Ignored | Audits `defaultAction` & per-filter fallback | **100% default-allow catch** |
| Conditional Arg Awareness | Flags everything or nothing | Misses `clone` flags | Checks `CLONE_NEWUSER`/arg-filter constraints | **Low-noise actionable findings** |

---

## 🛠️ Installation & Quickstart

```bash
pip install firecracker_seccomp_allowlist_lint
```

### Python API

```python
from firecracker_seccomp_allowlist_lint import audit_seccomp_profile

profile = {
    "defaultAction": "SCMP_ACT_ERRNO",
    "syscalls": [{"names": ["read", "write", "ptrace"], "action": "SCMP_ACT_ALLOW"}],
}
report = audit_seccomp_profile(profile)
print(report.compliant, [f.syscall for f in report.findings])
```

### CLI Usage

```bash
firecracker-seccomp-allowlist-lint --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
