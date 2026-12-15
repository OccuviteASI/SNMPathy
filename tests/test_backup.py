"""Full backup and restore: to move an SNMPathy instance to another computer."""

import io
import json
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from snmpathy import backup, collectors
from snmpathy.app import create_app
from snmpathy.config import Settings
from snmpathy.db import Database

REMOTE = ("203.0.113.9", 50000)


def _populated(tmp_path, make_device, db):
    dev = make_device("core-sw1", "10.0.0.1")
    make_device("edge-rtr", "10.0.0.2")
    collectors.create_collector(db, "Branch A")
    now = time.time()
    db.insert("alerts", {"fingerprint": "f1", "subject": "down", "severity": "critical", "state": "firing",
                         "message": "", "started_at": now, "fired_at": now, "last_eval": now, "device_id": dev["id"]})
    db.set_meta("admin_passcode", "pbkdf2-sha256$1$00$00")
    source_conf = tmp_path / "source.yaml"
    source_conf.write_text("http_port: 8080\nsyslog_udp_port: 514\napi_token: secret-token\n"
                           f"database: {db.path if hasattr(db, 'path') else 'x.db'}\n")
    return source_conf


def _target(tmp_path):
    folder = tmp_path / "target"
    folder.mkdir()
    conf = folder / "snmpathy.yaml"
    conf.write_text(f"database: {folder / 'snmpathy.db'}\nhttp_port: 8095\n")
    old = Database(str(folder / "snmpathy.db"))  # what the new instance had (e.g. empty)
    old.close()
    return Settings.load(conf), conf


def test_backup_while_running_restores_everything_elsewhere(tmp_path, make_device, db):
    source_conf = _populated(tmp_path, make_device, db)
    out = tmp_path / "backup.zip"
    manifest = backup.make_backup(db.path, out, source_conf)  # db stays open, as in a running server
    assert manifest["counts"]["devices"] == 2 and manifest["counts"]["collectors"] == 1 and manifest["config"]
    assert backup.check_backup(out)["hostname"] == manifest["hostname"]

    settings, conf = _target(tmp_path)
    result = backup.apply_restore(settings, out)
    restored = Database(settings.database)
    try:
        assert restored.scalar("SELECT COUNT(*) FROM devices") == 2
        assert restored.scalar("SELECT COUNT(*) FROM collectors") == 1
        assert restored.scalar("SELECT COUNT(*) FROM alerts") == 1
        assert restored.get_meta("admin_passcode") == "pbkdf2-sha256$1$00$00"
        assert "Restored from a backup" in restored.one(
            "SELECT message FROM events WHERE type = 'system.restore' ORDER BY id DESC")["message"]
    finally:
        restored.close()
    # The backup's settings, this computer's database and port.
    again = Settings.load(conf)
    assert again.syslog_udp_port == 514 and again.api_token == "secret-token"
    assert again.http_port == 8095 and Path(again.database) == Path(settings.database)
    assert Path(result["kept"]).name == "snmpathy.db.before-restore" and Path(result["kept"]).exists()


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_bad_backups_are_refused(tmp_path, db):
    good = tmp_path / "good.zip"
    backup.make_backup(db.path, good)
    with zipfile.ZipFile(good) as zf:
        db_bytes, manifest = zf.read("snmpathy.db"), json.loads(zf.read("manifest.json"))
    cases = {
        "not a zip": b"hello",
        "missing database": _zip({"manifest.json": json.dumps(manifest)}),
        "newer": _zip({"manifest.json": json.dumps({**manifest, "version": "99.0.0"}), "snmpathy.db": db_bytes}),
        "damaged": _zip({"manifest.json": json.dumps(manifest), "snmpathy.db": db_bytes[:4096] + b"\0" * 100}),
        "other database": _zip({"manifest.json": json.dumps(manifest), "snmpathy.db": b""}),
    }
    for label, data in cases.items():
        path = tmp_path / f"{label}.zip"
        path.write_bytes(data)
        with pytest.raises(backup.BackupError):
            backup.check_backup(path)
        assert label  # (for the failure message)


def test_staged_restore_is_applied_at_start(tmp_path, make_device, db):
    _populated(tmp_path, make_device, db)
    out = tmp_path / "backup.zip"
    backup.make_backup(db.path, out)
    settings, _ = _target(tmp_path)
    assert backup.apply_pending(settings) is None  # nothing staged
    backup.stage_restore(settings, out)
    assert backup.pending_path(settings).exists()
    result = backup.apply_pending(settings)
    assert result["counts"]["devices"] == 2 and not backup.pending_path(settings).exists()
    # A staged file that cannot be restored is set aside; the instance starts with what it has.
    backup.pending_path(settings).write_bytes(b"broken")
    assert "error" in backup.apply_pending(settings)
    assert (backup.pending_path(settings).parent / "restore-failed.zip").exists()


def test_backup_and_restore_through_server_admin(tmp_path, make_device, db):
    _populated(tmp_path, make_device, db)
    app = create_app(Settings(database=db.path), db=db, start_monitor=False)
    restarts = []
    app.state.stop_for_restart = lambda: restarts.append(1)
    with TestClient(app) as local, TestClient(app, client=REMOTE) as remote:
        assert remote.get("/api/system/backup").status_code == 403  # Server admin only
        r = local.get("/api/system/backup")
        assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
        assert "snmpathy-backup-" in r.headers["content-disposition"]
        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
            assert {"manifest.json", "snmpathy.db"} <= set(zf.namelist())
        assert remote.post("/api/system/restore", files={"backup": ("b.zip", r.content)}).status_code == 403
        bad = local.post("/api/system/restore", files={"backup": ("b.zip", b"nope")})
        assert bad.status_code == 422 and "not an SNMPathy backup" in bad.json()["detail"]
        ok = local.post("/api/system/restore", files={"backup": ("b.zip", r.content)})
        assert ok.status_code == 200 and ok.json()["restarting"] is True
        time.sleep(1.3)  # the restart is asked for once the answer has gone out
        assert restarts == [1]
        assert backup.pending_path(app.state.settings).exists()
        assert "Download full backup" in local.get("/admin").text


def test_cli_backup_and_restore(tmp_path, make_device, db, capsys):
    from snmpathy.cli import main as cli

    source_conf = tmp_path / "src.yaml"
    source_conf.write_text(f"database: {db.path}\n")
    make_device("sw9", "10.9.9.9")
    out = tmp_path / "cli-backup.zip"
    assert cli(["backup", str(out), "--config", str(source_conf)]) == 0
    assert "1 devices" in capsys.readouterr().out
    settings, conf = _target(tmp_path)
    assert cli(["restore", str(out), "--config", str(conf), "--yes"]) == 0
    restored = Database(settings.database)
    try:
        assert restored.scalar("SELECT COUNT(*) FROM devices") == 1
    finally:
        restored.close()
    (tmp_path / "junk.zip").write_bytes(b"x")
    assert cli(["restore", str(tmp_path / "junk.zip"), "--config", str(conf), "--yes"]) == 2


def test_serve_exits_75_to_be_started_again(monkeypatch, tmp_path):
    import types

    from snmpathy import cli

    async def fake_serve(settings, open_browser=False, on_app=None, **kw):
        app = types.SimpleNamespace(state=types.SimpleNamespace(restart_requested=True))
        on_app(app)

    monkeypatch.setattr(cli, "_serve", fake_serve)
    conf = tmp_path / "s.yaml"
    conf.write_text(f"database: {tmp_path / 's.db'}\n")
    assert cli.main(["serve", "--config", str(conf)]) == cli.RESTART_EXIT_CODE == 75


def test_waiting_for_the_previous_copy(monkeypatch):
    import os
    import subprocess
    import sys

    from snmpathy import procutil

    import threading

    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.6)"])
    assert procutil.process_alive(child.pid)
    threading.Thread(target=child.wait, daemon=True).start()  # as its real parent would
    monkeypatch.setenv(procutil.WAIT_PID_ENV, str(child.pid))
    started = time.monotonic()
    procutil.wait_for_previous_copy(timeout=10)
    child.wait()
    assert 0.3 < time.monotonic() - started < 9 and not procutil.process_alive(child.pid)
    assert procutil.WAIT_PID_ENV not in os.environ
