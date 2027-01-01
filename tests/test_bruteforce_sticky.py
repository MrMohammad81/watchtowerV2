"""
A subdomain found via DNS bruteforce must stay flagged as such, even when a
later bruteforce run (DNS resolution is inherently flaky) fails to resolve it
again. See database.mongo_manager.MongoManager.update_httpx.
"""
import sys
import os
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    import pymongo  # noqa: F401
except ImportError:
    sys.modules["pymongo"] = __import__("unittest.mock", fromlist=["MagicMock"]).MagicMock()
from database.mongo_manager import MongoManager  # noqa: E402


class FakeCollection:
    def __init__(self):
        self.docs = {}

    def find_one(self, where):
        return self.docs.get(where["url"])

    def insert_one(self, doc):
        self.docs[doc["url"]] = dict(doc)

    def update_one(self, where, update):
        doc = self.docs.setdefault(where["url"], {})
        doc.update(update.get("$set", {}))


def manager():
    m = MongoManager.__new__(MongoManager)
    m.httpx = FakeCollection()
    m.updates = FakeCollection()
    m.updates.insert_one = lambda doc: None
    m.domain_name = "example_com"
    return m


class StickyBruteforceTests(unittest.TestCase):
    def test_flag_never_reverts_to_false(self):
        m = manager()

        # Day 1: found via bruteforce.
        m.update_httpx([{"url": "https://dev.example.com", "status": "200", "bruteforce": True}])
        self.assertTrue(m.httpx.docs["https://dev.example.com"]["bruteforce"])

        # Day 2: puredns fails to resolve it this time (flaky DNS) - item comes back with
        # bruteforce False (or simply isn't re-marked). It must stay flagged True.
        m.update_httpx([{"url": "https://dev.example.com", "status": "200", "bruteforce": False}])
        self.assertTrue(m.httpx.docs["https://dev.example.com"]["bruteforce"],
                         "bruteforce flag must not flip back to False")

        # A brand-new subdomain never found by bruteforce stays False, as before.
        m.update_httpx([{"url": "https://api.example.com", "status": "200", "bruteforce": False}])
        self.assertFalse(m.httpx.docs["https://api.example.com"]["bruteforce"])

        # And one that becomes true later correctly flips False -> True.
        m.update_httpx([{"url": "https://api.example.com", "status": "200", "bruteforce": True}])
        self.assertTrue(m.httpx.docs["https://api.example.com"]["bruteforce"])

    def test_no_spurious_update_once_flag_is_already_true(self):
        m = manager()
        m.update_httpx([{"url": "https://dev.example.com", "status": "200", "bruteforce": True}])
        changes = m.update_httpx([{"url": "https://dev.example.com", "status": "200", "bruteforce": False}])
        self.assertEqual(changes, [], "a flaky bruteforce miss must not be reported as a change")


if __name__ == "__main__":
    unittest.main()
