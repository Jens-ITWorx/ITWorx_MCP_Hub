from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient


class WebStaticCacheHeaderTests(unittest.TestCase):
    """Hashed build assets are immutable; the SPA shell is always revalidated."""

    def _client(self, directory: str) -> TestClient:
        from services.runtime.web import build_app

        root = Path(directory)
        root.joinpath("index.html").write_text("<!doctype html>", encoding="utf-8")
        root.joinpath("favicon.svg").write_text("<svg/>", encoding="utf-8")
        root.joinpath("assets").mkdir()
        root.joinpath("assets", "index-AbC123.js").write_text("export {};", encoding="utf-8")
        with patch.dict(os.environ, {"HUB_WEB_ROOT": directory}):
            return TestClient(build_app())

    def test_hashed_assets_are_cached_immutably(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            response = self._client(directory).get("/assets/index-AbC123.js")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "public, max-age=31536000, immutable")

    def test_index_and_spa_fallback_are_revalidated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            client = self._client(directory)
            for path in ("/", "/index.html", "/projects/ludarium", "/favicon.svg"):
                with self.subTest(path=path):
                    response = client.get(path)
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.headers["cache-control"], "no-cache")

    def test_missing_asset_falls_back_to_index_without_immutable_caching(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            response = self._client(directory).get("/assets/missing-XyZ.js")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.text, "<!doctype html>")
        self.assertEqual(response.headers["cache-control"], "no-cache")

    def test_traversal_outside_the_web_root_serves_index_not_cached(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            response = self._client(directory).get("/assets/..%2f..%2fetc%2fpasswd")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.text, "<!doctype html>")
        self.assertEqual(response.headers["cache-control"], "no-cache")


if __name__ == "__main__":
    unittest.main()
