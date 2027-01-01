"""CLI entrypoint for firecracker-seccomp-allowlist-lint."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import SeccompAuditError, audit_seccomp_profile


def _demo_payloads() -> List[Dict[str, Any]]:
    return [
        {
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [
                {"names": ["read", "write", "exit_group", "futex"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["clone"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0, "op": "SCMP_CMP_MASKED_EQ", "value": 0x10000000, "valueTwo": 0}]},
            ],
        },
        {
            "vcpu": {
                "default_action": "Trap",
                "filter_action": "Allow",
                "filter": [{"syscall": "read"}, {"syscall": "ptrace"}, {"syscall": "bpf"}, {"syscall": "mount"}],
            }
        },
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="firecracker-seccomp-allowlist-lint",
        description="Audit OCI and Firecracker seccomp profiles for dangerous syscall exposure.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in compliant OCI and risky Firecracker demos")
    parser.add_argument("--input", type=str, help="Path to OCI or Firecracker seccomp JSON file")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        reports = [audit_seccomp_profile(item).to_dict() for item in _demo_payloads()]
        if args.json:
            print(json.dumps({"demo": True, "reports": reports}, indent=2))
        else:
            for idx, rep in enumerate(reports, start=1):
                print(
                    f"demo[{idx}] format={rep['format_detected']} compliant={rep['compliant']} "
                    f"risk_score={rep['risk_score']} exposed={rep['exposed_dangerous_syscalls']}"
                )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        profile = json.loads(Path(args.input).read_text(encoding="utf-8"))
        report = audit_seccomp_profile(profile)
    except (OSError, json.JSONDecodeError, SeccompAuditError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"format={report.format_detected} compliant={report.compliant} risk_score={report.risk_score}")
        for f in report.findings:
            print(f"[{f.severity}] {f.code} ({f.profile_section}:{f.syscall}): {f.message}")
    return 0 if report.compliant else 1


if __name__ == "__main__":
    raise SystemExit(main())
