from fastapi.testclient import TestClient

import server


def _set_session(token: str, *, issued_at: float, expires_at: float, last_activity_at: float) -> None:
    server._sessions[token] = {
        "issued_at": issued_at,
        "expires_at": expires_at,
        "last_activity_at": last_activity_at,
    }


def test_home_refreshes_activity_timestamp(monkeypatch):
    server._sessions.clear()
    monkeypatch.setattr(server, "AUTO_LOCK_SECONDS", 300)
    monkeypatch.setattr(server.time, "time", lambda: 110.0)
    monkeypatch.setattr(server.vault, "list", lambda: [])
    _set_session("t1", issued_at=100.0, expires_at=170.0, last_activity_at=100.0)

    client = TestClient(server.app)
    client.cookies.set(server.SESSION_COOKIE, "t1")
    response = client.get("/")

    assert response.status_code == 200
    assert server._sessions["t1"]["last_activity_at"] == 110.0


def test_home_requires_reauth_after_inactivity(monkeypatch):
    server._sessions.clear()
    monkeypatch.setattr(server, "AUTO_LOCK_SECONDS", 300)
    monkeypatch.setattr(server.time, "time", lambda: 500.0)
    _set_session("t2", issued_at=100.0, expires_at=560.0, last_activity_at=100.0)

    client = TestClient(server.app)
    client.cookies.set(server.SESSION_COOKIE, "t2")
    response = client.get("/")

    assert response.status_code == 401
    assert "MegaVault Locked" in response.text
    assert "t2" not in server._sessions
    assert "megavault_auth=\"\"" in response.headers["set-cookie"]


def test_add_refreshes_activity_and_writes_secret(monkeypatch):
    saved = {}
    server._sessions.clear()
    monkeypatch.setattr(server, "AUTO_LOCK_SECONDS", 300)
    monkeypatch.setattr(server.time, "time", lambda: 150.0)
    monkeypatch.setattr(server.vault, "add", lambda name, value: saved.update({name: value}))
    _set_session("t3", issued_at=100.0, expires_at=200.0, last_activity_at=110.0)

    client = TestClient(server.app)
    client.cookies.set(server.SESSION_COOKIE, "t3")
    response = client.post("/add", data={"name": "service", "value": "token"}, follow_redirects=False)

    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert saved == {"service": "token"}
    assert server._sessions["t3"]["last_activity_at"] == 150.0


def test_absolute_session_ttl_is_still_enforced(monkeypatch):
    server._sessions.clear()
    monkeypatch.setattr(server, "AUTO_LOCK_SECONDS", 300)
    monkeypatch.setattr(server.time, "time", lambda: 500.0)
    _set_session("t4", issued_at=100.0, expires_at=499.0, last_activity_at=498.0)

    client = TestClient(server.app)
    client.cookies.set(server.SESSION_COOKIE, "t4")
    response = client.get("/")

    assert response.status_code == 401
    assert "t4" not in server._sessions
