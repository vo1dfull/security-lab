import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import logsentry as ls  # noqa: E402

SAMPLE = os.path.join(ROOT, "samples", "auth.log")


def rules(findings):
    return [f.rule for f in findings]


class ParseTests(unittest.TestCase):
    def test_syslog_failed_password(self):
        e = ls.parse_line("Mar  4 10:00:01 h sshd[1]: Failed password for bob from 203.0.113.5 port 22 ssh2", 2026)
        self.assertEqual((e.kind, e.user, e.ip), ("ssh_fail", "bob", "203.0.113.5"))
        self.assertEqual(e.ts, datetime(2026, 3, 4, 10, 0, 1))

    def test_invalid_user_variant_wins_over_generic(self):
        e = ls.parse_line("Mar 4 10:00:01 h sshd[1]: Failed password for invalid user pi from 1.2.3.4 port 2 ssh2", 2026)
        self.assertEqual((e.kind, e.user), ("ssh_fail_invalid", "pi"))

    def test_iso_timestamp_and_ipv6(self):
        e = ls.parse_line("2026-03-04T10:00:01.123+00:00 h sshd[9]: Accepted publickey for amy from 2001:db8::7 port 5 ssh2", 2026)
        self.assertEqual((e.kind, e.user, e.ip, e.detail), ("ssh_success", "amy", "2001:db8::7", "publickey"))

    def test_sudo_success_and_failure(self):
        ok = ls.parse_line("Mar 4 10:00:01 h sudo:  amy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash", 2026)
        bad = ls.parse_line("Mar 4 10:00:01 h sudo:  amy : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", 2026)
        self.assertEqual((ok.kind, ok.detail), ("sudo_cmd", "/bin/bash"))
        self.assertEqual(bad.kind, "sudo_fail")

    def test_shadow_group_line_ignored(self):
        self.assertIsNone(ls.parse_line("Mar 4 10:00:01 h usermod[3]: add 'x' to shadow group 'sudo'", 2026))

    def test_noise_ignored(self):
        self.assertIsNone(ls.parse_line("Mar 4 10:00:01 h CRON[3]: pam_unix(cron:session): session opened", 2026))
        self.assertIsNone(ls.parse_line("garbage", 2026))


class DetectionTests(unittest.TestCase):
    def _fails(self, n, ip="203.0.113.9", user="root", step=5, start=0):
        return [f"Mar 4 10:{(start + i * step) // 60:02d}:{(start + i * step) % 60:02d} h sshd[1]: "
                f"Failed password for {user} from {ip} port 22 ssh2" for i in range(n)]

    def test_bruteforce_threshold(self):
        self.assertNotIn("ssh-bruteforce", rules(ls.detect(ls.parse_stream(self._fails(7), 2026))))
        self.assertIn("ssh-bruteforce", rules(ls.detect(ls.parse_stream(self._fails(8), 2026))))

    def test_bruteforce_respects_window(self):
        slow = self._fails(10, step=59)  # 10 attempts over ~9 minutes
        self.assertNotIn("ssh-bruteforce", rules(ls.detect(ls.parse_stream(slow, 2026))))

    def test_success_after_failures_is_critical(self):
        lines = self._fails(5, user="deploy") + [
            "Mar 4 10:01:00 h sshd[1]: Accepted password for deploy from 203.0.113.9 port 22 ssh2"]
        f = [x for x in ls.detect(ls.parse_stream(lines, 2026)) if x.rule == "ssh-success-after-fail"]
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0].severity, f[0].user, f[0].count), ("critical", "deploy", 5))

    def test_spray(self):
        lines = [f"Mar 4 10:00:{i:02d} h sshd[1]: Failed password for u{i} from 198.51.100.1 port 22 ssh2"
                 for i in range(5)]
        self.assertIn("ssh-spray", rules(ls.detect(ls.parse_stream(lines, 2026))))

    def test_lan_offhours_login_not_flagged(self):
        lines = ["Mar 4 03:00:00 h sshd[1]: Accepted publickey for amy from 10.0.0.5 port 22 ssh2"]
        self.assertNotIn("ssh-offhours", rules(ls.detect(ls.parse_stream(lines, 2026))))

    def test_is_public(self):
        self.assertFalse(ls._is_public("192.168.1.1"))
        self.assertFalse(ls._is_public("fe80::1"))
        self.assertTrue(ls._is_public("203.0.113.5"))
        self.assertFalse(ls._is_public("not-an-ip"))


class SampleScenarioTests(unittest.TestCase):
    """End-to-end: the bundled sample log tells a known story."""

    @classmethod
    def setUpClass(cls):
        with open(SAMPLE, encoding="utf-8") as fh:
            cls.events = ls.parse_stream(fh, 2026)
        cls.findings = ls.detect(cls.events)

    def test_expected_rules_fire(self):
        expected = {"ssh-success-after-fail", "ssh-bruteforce", "ssh-spray", "ssh-user-enum",
                    "ssh-root-login", "sudo-fail", "sudo-shell", "user-created",
                    "priv-group-add", "root-passwd", "ssh-offhours"}
        self.assertEqual(expected, set(rules(self.findings)))

    def test_sorted_by_severity(self):
        order = [ls.SEVERITY_ORDER[f.severity] for f in self.findings]
        self.assertEqual(order, sorted(order))
        self.assertEqual(self.findings[0].rule, "ssh-success-after-fail")

    def test_attack_chain_reconstructed(self):
        chains = ls.attack_chains(self.events, self.findings)
        self.assertEqual(len(chains), 1)
        steps = [s["step"] for s in chains[0]["steps"]]
        self.assertEqual(steps[1], "login as deploy")
        self.assertIn("created user sysupdate", steps)
        self.assertIn("added sysupdate to sudo", steps)

    def test_cli_json_and_fail_on(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = ls.main([SAMPLE, "--year", "2026", "--json", "--fail-on", "critical"])
        self.assertEqual(code, 2)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["stats"]["successful_logins"], 4)
        self.assertTrue(data["attack_chains"])

    def test_cli_text_runs(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(ls.main([SAMPLE, "--year", "2026", "--no-color", "-v"]), 0)
        self.assertIn("ATTACK CHAINS", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
