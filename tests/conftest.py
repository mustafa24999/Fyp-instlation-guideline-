import json
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))


class FakeVirusTotal(httpx.AsyncBaseTransport):
    """Stands in for virustotal.com so tests never use the internet."""

    def __init__(self, malicious=0, status=200, delay=0.0):
        self.malicious, self.status, self.delay, self.calls = malicious, status, delay, 0

    async def handle_async_request(self, request):
        import asyncio
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        body = {"data": {"attributes": {"last_analysis_stats": {
            "malicious": self.malicious, "suspicious": 0, "undetected": 70 - self.malicious, "harmless": 0}}}}
        return httpx.Response(self.status, content=json.dumps(body).encode())


@pytest.fixture
def make_client(tmp_path):
    from fastapi.testclient import TestClient
    from threatsift.api import create_app

    made = []

    def factory(vt=None):
        app = create_app(tmp_path, intel_transport=vt)
        client = TestClient(app)
        made.append(client)
        client.headers["X-ThreatSift-Token"] = app.state.token
        client.app_state = app.state
        return client
    yield factory
    for client in made:          # close each test client so no background threads are left running
        client.close()


class FakeVirusTotalScanner(httpx.AsyncBaseTransport):
    """A fake VirusTotal that does not know any link or file until it is asked to scan it (POST /urls or
    POST /files). The scan is 'queued' on the first check and 'completed' on the next, with per-engine answers."""

    ENGINES = {"Kaspersky": ("malicious", "phishing"), "ESET": ("malicious", "phishing site"),
               "Sophos": ("suspicious", "suspicious"), "Avira": ("harmless", "clean"),
               "Bkav": ("undetected", None), "Zillya": ("undetected", None)}

    def __init__(self, never_finishes=False):
        self.never_finishes = never_finishes
        self.requests = []           # (method, path) of every call, to check what was sent
        self.uploaded = []           # file bytes sent with POST /files
        self.checks = 0

    def answer(self):
        results = {name: {"engine_name": name, "category": cat, "result": res}
                   for name, (cat, res) in self.ENGINES.items()}
        stats = {c: sum(1 for cat, _ in self.ENGINES.values() if cat == c)
                 for c in ("malicious", "suspicious", "harmless", "undetected")}
        stats["timeout"] = 0
        return stats, results

    async def handle_async_request(self, request):
        path = request.url.path.split("/api/v3", 1)[-1]
        self.requests.append((request.method, path))
        if request.method == "POST" and path == "/urls":
            return httpx.Response(200, json={"data": {"type": "analysis", "id": "u-test-1"}})
        if request.method == "POST" and path == "/files":
            self.uploaded.append(request.read())
            return httpx.Response(200, json={"data": {"type": "analysis", "id": "f-test-1"}})
        if path.startswith("/analyses/"):
            self.checks += 1
            if self.never_finishes or self.checks < 2:
                return httpx.Response(200, json={"data": {"attributes": {"status": "queued", "stats": {}, "results": {}}}})
            stats, results = self.answer()
            return httpx.Response(200, json={"data": {"attributes": {"status": "completed", "stats": stats,
                                                                     "results": results}}})
        return httpx.Response(404, json={"error": {"code": "NotFoundError"}})


class FakeVirusTotalKnown(FakeVirusTotalScanner):
    """A fake VirusTotal that already knows every link and file (GET /urls/{id} and GET /files/{hash})."""

    async def handle_async_request(self, request):
        path = request.url.path.split("/api/v3", 1)[-1]
        self.requests.append((request.method, path))
        stats, results = self.answer()
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": stats,
                                                                 "last_analysis_results": results}}})
