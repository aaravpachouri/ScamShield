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

    def _with_key(self, key):
        import os
        os.environ["SCAMSHIELD_API_KEY"] = key

    def tearDown(self):
        import os
        os.environ.pop("SCAMSHIELD_API_KEY", None)

    def test_open_when_no_key_configured(self):
        r = self.client.post("/api/analyze", json={"text": ""})
        self.assertEqual(r.status_code, 422)  # reached validation, not blocked

    def test_key_required_when_configured(self):
        self._with_key("s3cret")
        self.assertEqual(self.client.post("/api/analyze", json={"text": "hi"}).status_code, 401)
        bad = self.client.post("/api/analyze", json={"text": "hi"}, headers={"X-API-Key": "nope"})
        self.assertEqual(bad.status_code, 401)
        ok = self.client.post("/api/analyze", json={"text": ""}, headers={"X-API-Key": "s3cret"})
        self.assertEqual(ok.status_code, 422)
        shot = self.client.post("/api/analyze-screenshot", files={"file": ("a.txt", b"hi", "text/plain")})
        self.assertEqual(shot.status_code, 401)

    def test_health_and_preflight_not_gated(self):
        self._with_key("s3cret")
        self.assertEqual(self.client.get("/api/health").status_code, 200)
        r = self.client.options(
            "/api/analyze",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,x-api-key",
            },
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn("x-api-key", r.headers.get("access-control-allow-headers", "").lower())

    def test_cors_headers_on_401(self):
        self._with_key("s3cret")
        r = self.client.post("/api/analyze", json={"text": "hi"}, headers={"Origin": "http://localhost:5173"})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.headers.get("access-control-allow-origin"), "http://localhost:5173")

    def test_no_lan_ip_in_default_cors(self):
        self.assertNotIn("192.168.", ",".join(api.allowed_origins))

    def test_bad_screenshot_type(self):
        r = self.client.post("/api/analyze-screenshot", files={"file": ("a.txt", b"hi", "text/plain")})
        self.assertEqual(r.status_code, 415)


if __name__ == "__main__":
    unittest.main()
