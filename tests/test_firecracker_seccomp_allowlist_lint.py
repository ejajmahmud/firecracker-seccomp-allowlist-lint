import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from firecracker_seccomp_allowlist_lint import (
    SeccompAuditError,
    __version__,
    audit_seccomp_profile,
)
from firecracker_seccomp_allowlist_lint.cli import main


class TestFirecrackerSeccompAllowlistLint(unittest.TestCase):
    def test_compliant_oci_profile_passes(self):
        self.assertEqual(__version__, "0.1.0")
        profile = {
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [
                {"names": ["read", "write", "brk", "mmap"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["clone"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0, "value": 0}]},
            ],
        }
        rep = audit_seccomp_profile(profile)
        self.assertEqual(rep.format_detected, "oci")
        self.assertTrue(rep.compliant)
        self.assertEqual(rep.risk_score, 0)

    def test_flags_dangerous_oci_syscalls_and_permissive_default(self):
        profile = {
            "defaultAction": "SCMP_ACT_ALLOW",
            "syscalls": [
                {"names": ["ptrace", "bpf", "kexec_load", "unshare", "mount", "clone"], "action": "SCMP_ACT_ALLOW"}
            ],
        }
        rep = audit_seccomp_profile(profile)
        self.assertFalse(rep.compliant)
        self.assertEqual(rep.risk_score, 100)
        codes = {f.code for f in rep.findings}
        self.assertIn("PERMISSIVE_DEFAULT_ACTION", codes)
        self.assertIn("DANGEROUS_SYSCALL_ALLOWED", codes)
        self.assertIn("UNCONSTRAINED_CLONE_SYSCALL", codes)
        for sc in ("ptrace", "bpf", "kexec_load", "unshare", "mount"):
            self.assertIn(sc, rep.exposed_dangerous_syscalls)

    def test_firecracker_profile_audit_and_overrides(self):
        fc = {
            "vmm": {
                "default_action": "Kill",
                "filter_action": "Allow",
                "filter": [{"syscall": "read"}, {"syscall": "open_by_handle_at"}, {"syscall": "userfaultfd"}],
            }
        }
        rep = audit_seccomp_profile(fc)
        self.assertEqual(rep.format_detected, "firecracker")
        self.assertFalse(rep.compliant)
        self.assertEqual(set(rep.exposed_dangerous_syscalls), {"open_by_handle_at", "userfaultfd"})

        rep_override = audit_seccomp_profile(fc, allowed_overrides=["open_by_handle_at", "userfaultfd"])
        self.assertTrue(rep_override.compliant)

    def test_invalid_profiles_raise_error(self):
        with self.assertRaises(SeccompAuditError):
            audit_seccomp_profile({"unknown": {}})
        with self.assertRaises(SeccompAuditError):
            audit_seccomp_profile({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": "bad"})

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["reports"][0]["compliant"])
        self.assertFalse(data["reports"][1]["compliant"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "oci.json"
            p.write_text(json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["compliant"])


if __name__ == "__main__":
    unittest.main()
