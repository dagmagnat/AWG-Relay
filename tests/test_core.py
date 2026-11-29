import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("relay", Path(__file__).resolve().parents[1] / "src/awg_relay.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def profile():
    return {"name": "test", "listen_ip": "0.0.0.0", "listen_port": 12000,
            "target_host": "vpn.example.com", "target_port": 52080, "interface": "eth0",
            "public_host": "relay.example.com", "allow_from": ["0.0.0.0/0"], "allow_private": False}


class CoreTests(unittest.TestCase):
    def test_valid_config_and_unknown_fields(self):
        cfg = {"schema": 1, "profiles": [profile()]}
        self.assertEqual(r.validate(cfg), cfg)
        for bad in [{**cfg, "command": "true"}, {**cfg, "schema": True}]:
            with self.assertRaises(r.Error):
                r.validate(bad)

    def test_input_rejection(self):
        for key, values in {"name": ["../x", "x\n-A INPUT -j ACCEPT"],
                            "listen_ip": ["127.0.0.1", "169.254.169.254", "::"],
                            "interface": ["eth0;id", "eth0\nACCEPT"],
                            "target_host": ["https://example.com", "8.8.8.8:53", "999.1.1.1"],
                            "listen_port": [0, 65536, True, "443"],
                            "allow_from": [["::/0"], [], ["hello"]]}.items():
            for value in values:
                cfg = {"schema": 1, "profiles": [{**profile(), key: value}]}
                with self.subTest(key=key, value=value), self.assertRaises(r.Error):
                    r.validate(cfg)

    def test_no_duplicate_entry_ports(self):
        p = profile()
        with self.assertRaises(r.Error):
            r.validate({"schema": 1, "profiles": [p, {**p, "name": "second"}]})

    def test_rules_are_scoped_both_directions(self):
        p = {**profile(), "target_ip": "8.8.8.8", "listen_ip": "198.18.0.1"}
        text = r.render([p])
        self.assertIn("--to-destination 8.8.8.8:52080", text)
        self.assertIn("--ctorigdstport 12000 --ctorigdst 198.18.0.1", text)
        self.assertIn("--ctdir REPLY -j ACCEPT", text)
        self.assertIn("--ctstate DNAT", text)
        self.assertIn("--ctdir ORIGINAL -j MASQUERADE", text)
        self.assertNotIn("-F INPUT", text)
        self.assertNotIn("-P FORWARD", text)
        self.assertNotIn("flush ruleset", text)

    def test_private_and_metadata_target_blocked(self):
        for ip in ["127.0.0.1", "169.254.169.254", "224.0.0.1", "0.0.0.0", "10.0.0.2", "255.255.255.255"]:
            with patch.object(r.socket, "getaddrinfo", return_value=[(0, 0, 0, "", (ip, 52080))]):
                with self.subTest(ip=ip), self.assertRaises(r.Error):
                    r.resolve(profile())

    def test_stable_dns_selection(self):
        answers = [(0, 0, 0, "", (ip, 52080)) for ip in ["9.9.9.9", "8.8.8.8"]]
        with patch.object(r.socket, "getaddrinfo", return_value=answers):
            self.assertEqual(r.resolve(profile(), "9.9.9.9"), "9.9.9.9")
            self.assertEqual(r.resolve(profile(), "1.1.1.1"), "8.8.8.8")

    def test_expire_is_not_global(self):
        seen = []
        with patch.object(r, "run", side_effect=lambda args, **kw: seen.append(args) or type("P", (), {"returncode": 0})()):
            r.expire({**profile(), "target_ip": "8.8.8.8"})
        self.assertEqual(seen, [["conntrack", "-D", "-p", "udp", "--dport", "12000", "--dst-nat", "8.8.8.8"]])


if __name__ == "__main__":
    unittest.main()
