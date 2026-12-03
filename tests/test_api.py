import unittest

from fastapi.testclient import TestClient

import api


class ApiTests(unittest.TestCase):
    def setUp(self):
        api._hits.clear()
        self.client = TestClient(api.app)

    def test_health(self):
        self.assertEqual(self.client.get("/api/health").json()["status"], "ok")

    def test_rejects_empty_and_oversized(self):
        self.assertEqual(self.client.post("/api/analyze", json={"text": ""}).status_code, 422)
        self.assertEqual(self.client.post("/api/analyze", json={"text": "a" * 12001}).status_code, 422)

    def test_rate_limit(self):
        old = api.RATE_LIMIT_PER_MINUTE
        api.RATE_LIMIT_PER_MINUTE = 3
        try:
            codes = [self.client.post("/api/analyze", json={"text": ""}).status_code for _ in range(5)]
        finally:
            api.RATE_LIMIT_PER_MINUTE = old
        self.assertEqual(codes[:3], [422, 422, 422])
        self.assertEqual(codes[3:], [429, 429])

    def test_health_not_limited(self):
        old = api.RATE_LIMIT_PER_MINUTE
        api.RATE_LIMIT_PER_MINUTE = 1
        try:
            self.assertTrue(all(self.client.get("/api/health").status_code == 200 for _ in range(4)))
        finally:
            api.RATE_LIMIT_PER_MINUTE = old

    def test_bad_screenshot_type(self):
        r = self.client.post("/api/analyze-screenshot", files={"file": ("a.txt", b"hi", "text/plain")})
        self.assertEqual(r.status_code, 415)


if __name__ == "__main__":
    unittest.main()
