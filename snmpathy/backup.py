"""Full backup and restore: everything an SNMPathy instance knows, to move it to another computer.

A backup is one ``.zip``:

* ``snmpathy.db`` - a consistent copy of the database made while SNMPathy keeps running (SQLite's
  online backup), so it holds devices, checks, history, dashboards, alerts, collectors and their
  tokens, Fusion servers, passcodes and every other setting stored in the database;
* ``snmpathy.yaml`` - the configuration file in use, if there is one;
* ``manifest.json`` - SNMPathy version, time, source computer and row counts.

Restoring replaces this instance's database with the backup's (the current one is kept as
``snmpathy.db.before-restore``) and takes the backup's settings except those that belong to this
computer (``MACHINE_KEYS``). A running SNMPathy cannot swap its own database, so the web page
stages the backup as ``restore-pending.zip`` and SNMPathy applies it at its next start
(``apply_pending``), before the database is opened.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import socket
import sqlite3
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, BinaryIO

from . import __version__

log = logging.getLogger("snmpathy.backup")

DB_NAME = "snmpathy.db"
CONFIG_NAME = "snmpathy.yaml"
MANIFEST_NAME = "manifest.json"
PENDING_NAME = "restore-pending.zip"
FORMAT = 1
# Settings that describe this computer, not the monitoring setup: a restore keeps this instance's.
MACHINE_KEYS = ("database", "http_host", "http_port", "downloads_dir")
COUNTED = ("devices", "checks", "alerts", "alert_rules", "collectors", "dashboards", "samples", "syslog")


class BackupError(ValueError):
    pass


def _version_tuple(text: str) -> tuple[int, ...]:
    from .selfupdate import parse_version

    return parse_version(text or "0")


def _counts(conn: sqlite3.Connection) -> dict[str, int]:
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in COUNTED if t in tables}


# ------------------------------------------------------------------ backup
def make_backup(db_path: str | os.PathLike, out: str | os.PathLike | BinaryIO,
                config_path: str | os.PathLike | None = None) -> dict[str, Any]:
    """Write a full backup of a (running) instance to ``out``; returns its manifest."""
    with tempfile.TemporaryDirectory(prefix="snmpathy-backup-") as tmp:
        copy = Path(tmp) / DB_NAME
        src = sqlite3.connect(f"file:{Path(db_path)}?mode=ro", uri=True)
        dst = sqlite3.connect(copy)
        try:
            src.backup(dst)  # consistent even while SNMPathy writes (WAL)
            counts = _counts(dst)
        finally:
            dst.close()
            src.close()
        manifest = {"format": FORMAT, "version": __version__, "created_at": time.time(),
                    "hostname": socket.gethostname(), "counts": counts,
                    "config": bool(config_path and Path(config_path).is_file())}
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            zf.writestr(MANIFEST_NAME, json.dumps(manifest, indent=2))
            zf.write(copy, DB_NAME)
            if manifest["config"]:
                zf.write(config_path, CONFIG_NAME)
    return manifest


# ------------------------------------------------------------------ checking
def check_backup(path: str | os.PathLike) -> dict[str, Any]:
    """The manifest of a valid backup this SNMPathy can restore (raises BackupError otherwise)."""
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise BackupError(f"not an SNMPathy backup (not a zip file): {exc}")
    with zf:
        names = set(zf.namelist())
        if MANIFEST_NAME not in names or DB_NAME not in names:
            raise BackupError("not an SNMPathy backup (manifest.json or snmpathy.db missing)")
        try:
            manifest = json.loads(zf.read(MANIFEST_NAME))
        except ValueError:
            raise BackupError("the backup's manifest is damaged")
        if _version_tuple(str(manifest.get("version", ""))) > _version_tuple(__version__):
            raise BackupError(f"the backup comes from SNMPathy {manifest.get('version')}, newer than this one "
                              f"({__version__}): update this SNMPathy first")
        with tempfile.TemporaryDirectory(prefix="snmpathy-check-") as tmp:
            db = Path(tmp) / DB_NAME
            with zf.open(DB_NAME) as src, db.open("wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            try:
                conn = sqlite3.connect(db)
                try:
                    ok = conn.execute("PRAGMA quick_check").fetchone()[0]
                    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
                finally:
                    conn.close()
            except sqlite3.DatabaseError as exc:
                raise BackupError(f"the backup's database cannot be read: {exc}")
            if ok != "ok":
                raise BackupError(f"the backup's database is damaged: {ok}")
            if "devices" not in tables or "meta" not in tables:
                raise BackupError("the backup's database is not an SNMPathy database")
    return manifest


# ------------------------------------------------------------------ restore
def _config_target(settings: Any) -> Path | None:
    from .webport import config_file

    return config_file(settings)


def _merged_config(backup_text: str, current: Path | None) -> str:
    """The backup's settings, with this computer's own (MACHINE_KEYS) kept."""
    import yaml

    restored = yaml.safe_load(backup_text) or {}
    if not isinstance(restored, dict):
        raise BackupError("the backup's snmpathy.yaml is not a settings file")
    mine = {}
    if current is not None and current.is_file():
        mine = yaml.safe_load(current.read_text(encoding="utf-8")) or {}
    for key in MACHINE_KEYS:
        restored.pop(key, None)
        if key in mine:
            restored[key] = mine[key]
    header = "# SNMPathy settings, restored from a backup (this computer's own database, address and port kept)\n"
    return header + yaml.safe_dump(restored, sort_keys=False, default_flow_style=False)


def apply_restore(settings: Any, path: str | os.PathLike) -> dict[str, Any]:
    """Replace this instance's database and settings with a backup's. SNMPathy must not be running."""
    manifest = check_backup(path)
    db = Path(settings.database).resolve()
    db.parent.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    kept = db.with_name(db.name + ".before-restore")
    if kept.exists():
        kept = db.with_name(f"{db.name}.before-restore-{stamp}")
    if db.exists():
        for suffix in ("", "-wal", "-shm"):  # the database is these files together
            part = Path(str(db) + suffix)
            if part.exists():
                os.replace(part, Path(str(kept) + suffix))
    part = db.with_name(db.name + ".restoring")
    with zipfile.ZipFile(path) as zf:
        with zf.open(DB_NAME) as src, part.open("wb") as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
        config_text = zf.read(CONFIG_NAME).decode("utf-8") if CONFIG_NAME in zf.namelist() else None
    os.replace(part, db)
    config_written = ""
    if config_text is not None:
        target = _config_target(settings)
        if target is not None:
            target.write_text(_merged_config(config_text, target), encoding="utf-8")
            config_written = str(target)
        else:
            log.warning("the backup's snmpathy.yaml was not applied: this instance runs without a settings file")
    from .db import Database

    restored = Database(str(db))
    try:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(manifest.get("created_at") or 0))
        restored.log_event("system.restore", f"Restored from a backup of {manifest.get('hostname', '?')} made {when} "
                           f"(SNMPathy {manifest.get('version', '?')}); the previous database is {kept.name}", "info")
    finally:
        restored.close()
    log.info("restored %s from %s (previous database kept as %s)", db, path, kept)
    return {**manifest, "kept": str(kept) if kept.exists() else "", "config_written": config_written}


def pending_path(settings: Any) -> Path:
    return Path(settings.database).resolve().parent / PENDING_NAME


def stage_restore(settings: Any, upload: str | os.PathLike) -> dict[str, Any]:
    """Check an uploaded backup and keep it to be restored at the next start."""
    manifest = check_backup(upload)
    target = pending_path(settings)
    shutil.copyfile(upload, target.with_suffix(".part"))
    os.replace(target.with_suffix(".part"), target)
    return manifest


def apply_pending(settings: Any) -> dict[str, Any] | None:
    """At start, before the database opens: restore a backup staged by the web page."""
    pending = pending_path(settings)
    if not pending.exists():
        return None
    try:
        result = apply_restore(settings, pending)
    except Exception as exc:  # keep the instance usable: start with the database it has
        failed = pending.with_name("restore-failed.zip")
        os.replace(pending, failed)
        log.error("the staged backup could not be restored (%s); kept as %s", exc, failed.name)
        return {"error": str(exc)}
    pending.unlink(missing_ok=True)
    return result
