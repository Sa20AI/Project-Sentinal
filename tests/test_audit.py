import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from sentinel_guard.audit import _firewall_status, parse_proc_tcp
from sentinel_guard.cli import main


class ParseProcTcpTests(unittest.TestCase):
    def test_parses_ipv4_listeners_and_ignores_non_listening_sockets(self) -> None:
        contents = (
            " sl local_address rem_address   st\n"
            " 0: 0100007F:1F90 00000000:0000 0A\n"
            " 1: 00000000:0050 00000000:0000 01\n"
            " 2: 00000000:01BB 00000000:0000 0A\n"
        )

        sockets = parse_proc_tcp(contents, "IPv4")

        self.assertEqual(
            [(item.address, item.port, item.is_exposed) for item in sockets],
            [("127.0.0.1", 8080, False), ("0.0.0.0", 443, True)],
        )

    def test_decodes_ipv6_unspecified_listener(self) -> None:
        contents = (
            " sl local_address rem_address   st\n"
            " 0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A\n"
        )

        sockets = parse_proc_tcp(contents, "IPv6")

        self.assertEqual(sockets[0].address, "::")
        self.assertTrue(sockets[0].is_exposed)


class FirewallStatusTests(unittest.TestCase):
    @patch("sentinel_guard.audit.subprocess.run")
    @patch("sentinel_guard.audit.shutil.which")
    def test_firewalld_not_running_is_not_mistaken_for_running(self, which, run) -> None:
        which.side_effect = lambda name: "/usr/bin/firewall-cmd" if name == "firewall-cmd" else None
        run.return_value.returncode = 0
        run.return_value.stdout = "not running\n"
        run.return_value.stderr = ""

        finding = _firewall_status()

        self.assertEqual(finding.status, "warning")
        self.assertIn("inactive", finding.summary)


class IncidentResponseCliTests(unittest.TestCase):
    @patch("sentinel_guard.cli.run_audit")
    @patch("sys.argv", ["sentinel-guard", "--incident-response"])
    def test_prints_checklist_without_running_audit(self, run_audit) -> None:
        output = StringIO()

        with redirect_stdout(output):
            result = main()

        self.assertEqual(result, 0)
        run_audit.assert_not_called()
        self.assertIn("Preserve evidence", output.getvalue())
        self.assertIn("Do not trace or attack an IP address", output.getvalue())


if __name__ == "__main__":
    unittest.main()
