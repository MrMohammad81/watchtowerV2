import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from network import scope  # noqa: E402

RANGES = ["141.203.0.0/16", "217.149.224.0/20", "2a00:1ba0:2::/48", "2a00:1ba0:3::/48"]


class ScopeTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(scope.parse_value("as6720"), ("asn", "AS6720"))
        self.assertEqual(scope.parse_value("217.116.64.10"), ("ip", "217.116.64.10"))
        self.assertEqual(scope.parse_value(RANGES[2]), ("cidr", RANGES[2]))
        for bad in ("10.0.0.0/8", "141.203.1.1/16", "0.0.0.0/0", "example.com", ""):
            with self.assertRaises(scope.ScopeError, msg=bad):
                scope.parse_value(bad)

    def test_labels_and_errors(self):
        items, errors = scope.parse_lines("AS6720 1/2 | 141.203.0.0/16\n\nnope")
        self.assertEqual(items[0]["label"], "AS6720 1/2")
        self.assertEqual(len(errors), 1)

    def test_scope_and_exclude(self):
        self.assertTrue(scope.in_scope("141.203.5.5", RANGES))
        self.assertFalse(scope.in_scope("141.203.5.5", RANGES, ["141.203.5.0/24"]))
        self.assertFalse(scope.in_scope("8.8.8.8", RANGES))
        self.assertTrue(scope.in_scope("2a00:1ba0:2::1", RANGES))

    def test_summary(self):
        s = scope.summary(RANGES + ["141.203.1.1"])
        self.assertEqual((s["ipv4_addresses"], s["ipv4_chunks"], s["ipv6_ranges"]), (69632, 272, 2))
        self.assertEqual(scope.summary(RANGES, ["141.203.0.0/24"])["ipv4_addresses"], 69376)


if __name__ == "__main__":
    unittest.main()
