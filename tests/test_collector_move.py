"""Moving collectors to a new server: they follow once it accepts them, and remember it."""

import asyncio
import json

from fastapi.testclient import TestClient

from snmpathy import collector_agent, collectors
from snmpathy.app import create_app
from snmpathy.collector_agent import CollectorAgent
from snmpathy.config import Settings

REMOTE = ("203.0.113.9", 50000)


class _Answers:
    """httpx.AsyncClient stand-in: answers the config request with the given status codes in turn."""

    def __init__(self, codes):
        self.codes, self.calls = list(codes), []

    def __call__(self, base_url, **kw):
        outer = self

        class Client:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def get(self, path):
                outer.calls.append(base_url + path)
                code = outer.codes.pop(0) if outer.codes else 200
                if code is None:
                    import httpx

                    raise httpx.ConnectError("refused")
                return type("R", (), {"status_code": code})()

        return Client()


def test_agent_moves_only_once_the_new_server_accepts_it(tmp_path, monkeypatch):
    import httpx

    answers = _Answers([None, 401, 200])  # not up yet, backup not restored yet, ready
    monkeypatch.setattr(httpx, "AsyncClient", answers)
    agent = CollectorAgent("http://old:8080", "col_x", state_dir=tmp_path)

    async def run():
        assert await agent.try_new_server("http://new:8080") is False  # unreachable
        assert await agent.try_new_server("http://new:8080") is False  # token not accepted
        assert agent.server == "http://old:8080"
        assert await agent.try_new_server("http://new:8080") is True
    asyncio.run(run())
    assert agent.server == "http://new:8080" and len(answers.calls) == 3
    saved = json.loads((tmp_path / "server-override.json").read_text())
    assert saved["server"] == "http://new:8080" and saved["from"] == "http://old:8080"
    # After a restart the collector stays on the new server...
    assert CollectorAgent("http://old:8080", "col_x", state_dir=tmp_path).server == "http://new:8080"
    # ...unless it was set up again for a different server since.
    assert CollectorAgent("http://other:8080", "col_y", state_dir=tmp_path).server == "http://other:8080"


def test_agent_keeps_trying_in_the_background(tmp_path, monkeypatch):
    import httpx

    answers = _Answers([None, None, 200])
    monkeypatch.setattr(httpx, "AsyncClient", answers)
    monkeypatch.setattr(CollectorAgent, "MOVE_CHECK_EVERY", 0.01)
    monkeypatch.setattr(collector_agent.asyncio, "sleep", _fast_sleep(asyncio.sleep))
    agent = CollectorAgent("http://old:8080", "col_x", state_dir=tmp_path)

    async def run():
        agent._set_move_to("http://new:8080/")
        await asyncio.wait_for(agent._move_task, 5)
        agent._set_move_to("http://new:8080")  # already there: nothing more to do
        assert agent._move_task.done()
    asyncio.run(run())
    assert agent.server == "http://new:8080" and len(answers.calls) == 3


def _fast_sleep(real):
    async def sleep(seconds, *a, **kw):
        return await real(min(seconds, 0.01), *a, **kw)
    return sleep


def test_server_tells_collectors_where_to_move(tmp_path, db):
    _, token = collectors.create_collector(db, "Branch A")
    app = create_app(Settings(database=db.path), db=db, start_monitor=False)
    auth = {"Authorization": f"Bearer {token}"}
    with TestClient(app) as local, TestClient(app, client=REMOTE) as remote:
        assert local.get("/api/collector/v1/poll?wait=0", headers=auth).json()["move_to"] == ""
        assert remote.put("/api/collectors/move", json={"url": "http://192.168.5.20:8080"}).status_code == 403
        assert local.put("/api/collectors/move", json={"url": "not a url"}).status_code == 422
        r = local.put("/api/collectors/move", json={"url": "http://192.168.5.20:8080/"})
        assert r.json() == {"move_to": "http://192.168.5.20:8080"}
        assert local.get("/api/collector/v1/poll?wait=0", headers=auth).json()["move_to"] == "http://192.168.5.20:8080"
        page = local.get("/collectors").text
        assert "Collectors are moving to" in page and "192.168.5.20:8080" in page and "Cancel the move" in page
        assert local.delete("/api/collectors/move").json() == {"move_to": ""}
        assert local.get("/api/collector/v1/poll?wait=0", headers=auth).json()["move_to"] == ""
        assert 'id="move-form"' in local.get("/collectors").text
        assert db.scalar("SELECT COUNT(*) FROM collectors") == 1  # DELETE /move did not delete a collector
