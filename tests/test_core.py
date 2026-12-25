import unittest
from sentinel.core import parse_auth_line

class ParserTests(unittest.TestCase):
    def test_failed_password_is_minimised(self):
        event = parse_auth_line("2026-12-25T10:00:00+00:00 pi sshd[123]: Failed password for admin from 203.0.113.7 port 22 ssh2", "test")
        self.assertEqual(event["event_type"], "ssh_failed")
        self.assertEqual(event["severity"], "warning")
        self.assertEqual(event["remote_ip"], "203.0.113.7")
        self.assertEqual(event["username"], "admin")
        self.assertNotIn("raw", event)
        self.assertNotIn("port 22", event["message"])
    def test_invalid_user_is_detected(self):
        event = parse_auth_line("sshd: Invalid user guest from 2001:db8::8", "test")
        self.assertEqual(event["event_type"], "ssh_invalid_user")
        self.assertEqual(event["remote_ip"], "2001:db8::8")
    def test_successful_login_is_info(self):
        event = parse_auth_line("sshd: Accepted publickey for pi from 192.0.2.4 port 22 ssh2", "test")
        self.assertEqual(event["event_type"], "ssh_accepted")
        self.assertEqual(event["severity"], "info")
    def test_sudo_is_recorded_without_command_line(self):
        event = parse_auth_line("sudo: pi : TTY=pts/0 ; PWD=/home/pi ; USER=root ; COMMAND=/usr/bin/id", "test")
        self.assertEqual(event["event_type"], "sudo_activity")
        self.assertNotIn("/usr/bin/id", event["message"])
    def test_unrelated_line_is_ignored(self):
        self.assertIsNone(parse_auth_line("kernel: CPU frequency changed", "test"))
    def test_non_auth_service_is_ignored(self):
        self.assertIsNone(parse_auth_line("app: Failed password for admin from 203.0.113.7", "test"))

if __name__ == "__main__":
    unittest.main()