"""Check the offline artifact against the same synthetic comparison API."""
import json
from pathlib import Path
import re
import unittest
from skillguard.review import examples


class Preview(unittest.TestCase):
    def test_shared_fixture_snapshot(self):
        page = (Path(__file__).resolve().parents[1] / 'Review.html').read_text(encoding='utf-8')
        payload = re.findall(r'<script type="application/json" id="cases">(.*?)</script>', page, re.S)
        self.assertEqual(len(payload), 1)
        self.assertEqual(json.loads(payload[0]), json.loads(json.dumps(examples())))
        self.assertNotIn('<', payload[0])
        self.assertNotIn('CANARY', page)
        self.assertIn("connect-src 'none'", page)
        self.assertNotRegex(page, r'(?i)innerHTML|localStorage|sessionStorage|fetch\(|XMLHttpRequest|websocket|sendBeacon|\b(?:src|href)=')
