"""REST API (mounted at ``/api``). Interactive docs are served at ``/docs``."""

from __future__ import annotations

import time
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from . import dashboards, reporting, reports, scheduled, services, storage
from .db import Database
from .adminauth import require_admin, require_local
from .services import ValidationError
from .snmp.client import PySnmpClient, SnmpCredentials, SnmpError
from .snmp.discovery import discover
from .syslog import search as syslog_search

router = APIRouter(prefix="/api")


def get_db(request: Request) -> Database:
    return request.app.state.db


def get_monitor(request: Request):
    monitor = request.app.state.monitor
    if monitor is None:
        raise HTTPException(503, "monitoring engine is not running")
    return monitor


def _not_found(what: str):
    return HTTPException(404, f"{what} not found")


def _time_range(range_: str | None, start: float | None, end: float | None, default: str = "24h") -> tuple[float, float]:
    end = end or time.time()
    if start is None:
        start = end - syslog_search.parse_duration(range_ or default)
    return float(start), float(end)


# ======================================================================= models
class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    enabled: bool = True
    snmp_enabled: bool = True
    snmp_version: Literal["1", "2c", "3"] = "2c"
    snmp_port: int = Field(161, ge=1, le=65535)
    snmp_community: str = "public"
    v3_user: str = ""
    v3_auth_proto: str = "sha"
    v3_auth_key: str = ""
    v3_priv_proto: str = "aes"
    v3_priv_key: str = ""
    v3_context: str = ""
    poll_interval: int = Field(300, ge=10, le=86400)
    location: str = ""
    tags: list[str] = []
    notes: str = ""
    avail_mode: Literal["any", "all", "quorum", "snmp", "checks"] = "any"
    avail_min: int = Field(2, ge=1, le=20)
    snmp_down_after: int = Field(1, ge=1, le=20)
    collector_id: Optional[int] = None
    add_ping_check: bool = True


class DevicePatch(BaseModel):
    name: Optional[str] = None
    hostname: Optional[str] = None
    enabled: Optional[bool] = None
    snmp_enabled: Optional[bool] = None
    snmp_version: Optional[Literal["1", "2c", "3"]] = None
    snmp_port: Optional[int] = Field(None, ge=1, le=65535)
    snmp_community: Optional[str] = None
    v3_user: Optional[str] = None
    v3_auth_proto: Optional[str] = None
    v3_auth_key: Optional[str] = None
    v3_priv_proto: Optional[str] = None
    v3_priv_key: Optional[str] = None
    v3_context: Optional[str] = None
    poll_interval: Optional[int] = Field(None, ge=10, le=86400)
    location: Optional[str] = None
    tags: Optional[list[str]] = None
    notes: Optional[str] = None
    avail_mode: Optional[Literal["any", "all", "quorum", "snmp", "checks"]] = None
    avail_min: Optional[int] = Field(None, ge=1, le=20)
    snmp_down_after: Optional[int] = Field(None, ge=1, le=20)
    collector_id: Optional[int] = None


class SnmpTestIn(BaseModel):
    hostname: str
    snmp_version: Literal["1", "2c", "3"] = "2c"
    snmp_port: int = 161
    snmp_community: str = "public"
    v3_user: str = ""
    v3_auth_proto: str = "sha"
    v3_auth_key: str = ""
    v3_priv_proto: str = "aes"
    v3_priv_key: str = ""
    v3_context: str = ""
    collector_id: Optional[int] = None


class MetricIn(BaseModel):
    key: str
    oid: str
    oid2: str = ""
    kind: Literal["gauge", "counter", "ratio", "ratio_free"] = "gauge"
    label: str = ""
    instance: str = ""
    unit: str = ""
    scale: float = 1.0
    counter_bits: int = 64


class CheckIn(BaseModel):
    name: Optional[str] = None
    type: Literal["icmp", "tcp", "http", "snmp", "dns", "nagios", "passive"]
    target: str = Field(min_length=1)
    port: Optional[int] = Field(None, ge=1, le=65535)
    interval: int = Field(60, ge=5, le=86400)
    timeout: float = Field(5, gt=0, le=120)
    retries: int = Field(2, ge=0, le=20)
    options: dict[str, Any] = {}
    enabled: bool = True
    public: bool = False
    affects_device: bool = True
    device_id: Optional[int] = None
    collector_id: Optional[int] = None


class CheckPatch(BaseModel):
    name: Optional[str] = None
    type: Optional[Literal["icmp", "tcp", "http", "snmp", "dns", "nagios", "passive"]] = None
    target: Optional[str] = None
    port: Optional[int] = Field(None, ge=1, le=65535)
    interval: Optional[int] = Field(None, ge=5, le=86400)
    timeout: Optional[float] = Field(None, gt=0, le=120)
    retries: Optional[int] = Field(None, ge=0, le=20)
    options: Optional[dict[str, Any]] = None
    enabled: Optional[bool] = None
    public: Optional[bool] = None
    affects_device: Optional[bool] = None
    device_id: Optional[int] = None
    collector_id: Optional[int] = None


class RuleIn(BaseModel):
    name: str
    kind: Literal["metric", "check", "device", "syslog", "flow"]
    enabled: bool = True
    severity: Literal["critical", "warning", "info"] = "warning"
    device_id: Optional[int] = None
    device_tag: str = ""
    metric_key: str = ""
    instance: str = ""
    operator: Literal[">", ">=", "<", "<=", "==", "!="] = ">"
    threshold: Optional[float] = None
    for_seconds: int = Field(0, ge=0)
    syslog_query: str = ""
    syslog_severity: Optional[int] = Field(None, ge=0, le=7)
    window_seconds: int = Field(300, ge=10)
    count_threshold: int = Field(1, ge=1)
    skip_online_devices: bool = True
    channels: list[int] = []
    description: str = ""


class RulePatch(BaseModel):
    name: Optional[str] = None
    kind: Optional[Literal["metric", "check", "device", "syslog", "flow"]] = None
    enabled: Optional[bool] = None
    severity: Optional[Literal["critical", "warning", "info"]] = None
    device_id: Optional[int] = None
    device_tag: Optional[str] = None
    metric_key: Optional[str] = None
    instance: Optional[str] = None
    operator: Optional[Literal[">", ">=", "<", "<=", "==", "!="]] = None
    threshold: Optional[float] = None
    for_seconds: Optional[int] = Field(None, ge=0)
    syslog_query: Optional[str] = None
    syslog_severity: Optional[int] = Field(None, ge=0, le=7)
    window_seconds: Optional[int] = Field(None, ge=10)
    count_threshold: Optional[int] = Field(None, ge=1)
    skip_online_devices: Optional[bool] = None
    channels: Optional[list[int]] = None
    description: Optional[str] = None


class ChannelIn(BaseModel):
    name: str
    type: Literal["webhook", "slack", "teams", "discord", "pagerduty", "email", "log"]
    config: dict[str, Any] = {}
    enabled: bool = True


class ChannelPatch(BaseModel):
    name: Optional[str] = None
    config: Optional[dict[str, Any]] = None
    enabled: Optional[bool] = None


class MaintenanceIn(BaseModel):
    name: str
    device_id: Optional[int] = None
    check_id: Optional[int] = None
    starts_at: Optional[float] = None
    ends_at: Optional[float] = None
    duration_minutes: Optional[float] = Field(None, gt=0)


class AckIn(BaseModel):
    by: str = ""


def _patch(model: BaseModel) -> dict[str, Any]:
    return model.model_dump(exclude_unset=True)


def _guard(fn, *args):
    try:
        return fn(*args)
    except ValidationError as exc:
        raise HTTPException(422, str(exc)) from exc
    except KeyError as exc:
        raise _not_found("object") from exc


# ======================================================================= status
@router.get("/status", tags=["system"])
def status(db: Database = Depends(get_db)):
    return services.overview(db)


@router.get("/system", tags=["system"])
def system(request: Request, db: Database = Depends(get_db)):
    from . import __version__, version_string
    from .checks.probes import detect_icmp_mode
    import platform
    import sys

    monitor = request.app.state.monitor
    return {
        "version": __version__,
        "build": version_string(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "icmp_mode": detect_icmp_mode(),
        "fts": db.has_fts,
        "database": db.path,
        "db": storage.database_stats(db),
        "monitor": monitor.status() if monitor else None,
    }


@router.get("/events", tags=["system"])
def events(db: Database = Depends(get_db), device_id: Optional[int] = None, check_id: Optional[int] = None,
           level: Optional[str] = None, limit: int = Query(100, le=1000)):
    clauses, params = [], []
    if device_id:
        clauses.append("device_id = ?"); params.append(device_id)
    if check_id:
        clauses.append("check_id = ?"); params.append(check_id)
    if level:
        clauses.append("level = ?"); params.append(level)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return db.query(f"SELECT * FROM events {where} ORDER BY ts DESC, id DESC LIMIT ?", [*params, limit])


# ====================================================================== devices
@router.get("/devices", tags=["devices"])
def list_devices(db: Database = Depends(get_db), tag: Optional[str] = None, status: Optional[str] = None,
                 q: Optional[str] = None):
    rows = [services.public_device(d) for d in db.query("SELECT * FROM devices ORDER BY name COLLATE NOCASE")]
    if tag:
        rows = [d for d in rows if tag in d["tags"]]
    if status:
        rows = [d for d in rows if d["status"] == status]
    if q:
        ql = q.lower()
        rows = [d for d in rows if ql in d["name"].lower() or ql in d["hostname"].lower()
                or ql in (d["sys_descr"] or "").lower() or ql in (d["location"] or "").lower()]
    return rows


@router.post("/devices", status_code=201, tags=["devices"])
async def create_device(body: DeviceIn, request: Request, db: Database = Depends(get_db)):
    values = body.model_dump()
    add_ping = values.pop("add_ping_check")
    device = _guard(services.create_device, db, values, add_ping)
    monitor = request.app.state.monitor
    if monitor and device["snmp_enabled"]:
        monitor.reschedule_device(device["id"])
    return services.public_device(device)


class DeviceBulkIn(BaseModel):
    ids: list[int] = Field(min_length=1)
    action: Literal["update", "delete"] = "update"
    values: DevicePatch = DevicePatch()


@router.post("/devices/bulk", tags=["devices"])
def bulk_devices(body: DeviceBulkIn, request: Request, db: Database = Depends(get_db)):
    """Apply the same change (e.g. new SNMP credentials) to many devices, or delete them."""
    values = _patch(body.values)
    for unique in ("name", "hostname"):
        values.pop(unique, None)
    monitor = request.app.state.monitor
    done, errors = [], []
    for device_id in body.ids:
        try:
            if body.action == "delete":
                services.delete_device(db, device_id)
                if monitor:
                    monitor.forget_device(device_id)
            else:
                services.update_device(db, device_id, values)
                if monitor:
                    monitor.reschedule_device(device_id)
            done.append(device_id)
        except (KeyError, ValidationError) as exc:
            errors.append({"id": device_id, "error": str(exc)})
    return {"ok": not errors, "updated": len(done), "ids": done, "errors": errors}


@router.post("/devices/test", tags=["devices"])
async def test_snmp(body: SnmpTestIn):
    """Try SNMP credentials without saving anything and report what was found."""
    creds = SnmpCredentials.from_device(body.model_dump())
    client = PySnmpClient(body.hostname, creds, timeout=2, retries=1)
    try:
        result = await discover(client)
    except SnmpError as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        client.close()
    return {
        "ok": True,
        "system": result.system,
        "interfaces": len(result.interfaces),
        "metrics": len(result.metrics),
    }


@router.get("/devices/{device_id}", tags=["devices"])
def get_device(device_id: int, db: Database = Depends(get_db)):
    device = db.one("SELECT * FROM devices WHERE id = ?", (device_id,))
    if not device:
        raise _not_found("device")
    return services.public_device(device)


@router.patch("/devices/{device_id}", tags=["devices"])
def patch_device(device_id: int, body: DevicePatch, request: Request, db: Database = Depends(get_db)):
    device = _guard(services.update_device, db, device_id, _patch(body))
    monitor = request.app.state.monitor
    if monitor:
        monitor.reschedule_device(device_id)
    return services.public_device(device)


@router.delete("/devices/{device_id}", status_code=204, tags=["devices"])
def delete_device(device_id: int, request: Request, db: Database = Depends(get_db)):
    _guard(services.delete_device, db, device_id)
    monitor = request.app.state.monitor
    if monitor:
        monitor.forget_device(device_id)


@router.post("/devices/{device_id}/discover", tags=["devices"])
async def rediscover(device_id: int, monitor=Depends(get_monitor)):
    try:
        return await monitor.discover_device(device_id)
    except KeyError:
        raise _not_found("device")
    except SnmpError as exc:
        raise HTTPException(502, f"SNMP discovery failed: {exc}")


@router.post("/devices/{device_id}/poll", tags=["devices"])
async def poll_now(device_id: int, monitor=Depends(get_monitor)):
    try:
        return await monitor.poll_now(device_id)
    except KeyError:
        raise _not_found("device")


@router.get("/devices/{device_id}/interfaces", tags=["devices"])
def device_interfaces(device_id: int, db: Database = Depends(get_db)):
    return db.query("SELECT * FROM interfaces WHERE device_id = ? ORDER BY if_index", (device_id,))


@router.get("/devices/{device_id}/metrics", tags=["devices"])
def device_metrics(device_id: int, db: Database = Depends(get_db), key: Optional[str] = None):
    if key:
        return db.query("SELECT * FROM metrics WHERE device_id = ? AND key = ? ORDER BY instance",
                        (device_id, key))
    return db.query("SELECT * FROM metrics WHERE device_id = ? ORDER BY key, instance", (device_id,))


@router.post("/devices/{device_id}/metrics", status_code=201, tags=["devices"])
def add_metric(device_id: int, body: MetricIn, db: Database = Depends(get_db)):
    return _guard(services.add_custom_metric, db, device_id, body.model_dump())


@router.delete("/metrics/{metric_id}", status_code=204, tags=["metrics"])
def delete_metric(metric_id: int, db: Database = Depends(get_db)):
    with db.transaction():
        db.execute("DELETE FROM samples WHERE metric_id = ?", (metric_id,))
        db.execute("DELETE FROM rollups WHERE metric_id = ?", (metric_id,))
        db.execute("DELETE FROM metrics WHERE id = ?", (metric_id,))


@router.patch("/metrics/{metric_id}", tags=["metrics"])
def toggle_metric(metric_id: int, enabled: bool, db: Database = Depends(get_db)):
    db.execute("UPDATE metrics SET enabled = ? WHERE id = ?", (int(enabled), metric_id))
    return db.one("SELECT * FROM metrics WHERE id = ?", (metric_id,))


@router.get("/metrics/{metric_id}/series", tags=["metrics"])
def metric_series(metric_id: int, db: Database = Depends(get_db), range: str = "24h",
                  start: Optional[float] = None, end: Optional[float] = None, resolution: str = "auto"):
    metric = db.one("SELECT * FROM metrics WHERE id = ?", (metric_id,))
    if not metric:
        raise _not_found("metric")
    s, e = _time_range(range, start, end)
    data = storage.series(db, metric_id, s, e, resolution)
    return {"metric": metric, "start": s, "end": e, **data}


@router.get("/metrics/{metric_id}/summary", tags=["metrics"])
def metric_summary(metric_id: int, db: Database = Depends(get_db), range: str = "24h"):
    s, e = _time_range(range, None, None)
    return storage.metric_summary(db, metric_id, s, e)


# ======================================================================= checks
@router.get("/checks", tags=["checks"])
def list_checks(db: Database = Depends(get_db), device_id: Optional[int] = None, state: Optional[str] = None):
    sql = "SELECT checks.*, devices.name AS device_name FROM checks LEFT JOIN devices ON devices.id = checks.device_id"
    clauses, params = [], []
    if device_id:
        clauses.append("checks.device_id = ?"); params.append(device_id)
    if state:
        clauses.append("checks.state = ?"); params.append(state)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    return [services.public_check(c) for c in db.query(sql + " ORDER BY checks.name COLLATE NOCASE", params)]


@router.post("/checks", status_code=201, tags=["checks"])
def create_check(body: CheckIn, request: Request, db: Database = Depends(get_db)):
    values = body.model_dump()
    if values.get("name") is None:
        values.pop("name")
    check = _guard(services.create_check, db, values)
    if request.app.state.monitor:
        request.app.state.monitor.reschedule_check(check["id"])
    return services.public_check(check)


@router.get("/checks/{check_id}", tags=["checks"])
def get_check(check_id: int, db: Database = Depends(get_db)):
    check = db.one("SELECT * FROM checks WHERE id = ?", (check_id,))
    if not check:
        raise _not_found("check")
    return services.public_check(check)


@router.patch("/checks/{check_id}", tags=["checks"])
def patch_check(check_id: int, body: CheckPatch, request: Request, db: Database = Depends(get_db)):
    check = _guard(services.update_check, db, check_id, _patch(body))
    if request.app.state.monitor:
        request.app.state.monitor.reschedule_check(check_id)
    return services.public_check(check)


@router.delete("/checks/{check_id}", status_code=204, tags=["checks"])
def delete_check(check_id: int, db: Database = Depends(get_db)):
    services.delete_check(db, check_id)


@router.post("/checks/{check_id}/run", tags=["checks"])
async def run_check(check_id: int, monitor=Depends(get_monitor)):
    try:
        return services.public_check(await monitor.run_check_now(check_id))
    except KeyError:
        raise _not_found("check")


@router.get("/checks/{check_id}/heartbeats", tags=["checks"])
def heartbeats(check_id: int, db: Database = Depends(get_db), range: str = "24h",
               start: Optional[float] = None, end: Optional[float] = None, limit: int = Query(5000, le=50000)):
    s, e = _time_range(range, start, end)
    return db.query(
        "SELECT ts, ok, latency_ms, message FROM heartbeats WHERE check_id = ? AND ts >= ? AND ts <= ? "
        "ORDER BY ts DESC LIMIT ?",
        (check_id, s, e, limit),
    )[::-1]


@router.get("/checks/{check_id}/outages", tags=["checks"])
def outages(check_id: int, db: Database = Depends(get_db), limit: int = Query(100, le=1000)):
    return db.query("SELECT * FROM outages WHERE check_id = ? ORDER BY started_at DESC LIMIT ?", (check_id, limit))


@router.get("/checks/{check_id}/uptime", tags=["checks"])
def check_uptime(check_id: int, db: Database = Depends(get_db), days: int = Query(90, ge=1, le=366)):
    check = db.one("SELECT * FROM checks WHERE id = ?", (check_id,))
    if not check:
        raise _not_found("check")
    now = time.time()
    return {
        "windows": {name: reports.availability(db, check, now - secs, now, now)
                    for name, secs in reports.WINDOWS.items()},
        "daily": reports.daily_bars(db, check, days, now),
    }


# ======================================================================= syslog
def _syslog_filter(request: Request) -> syslog_search.SyslogFilter:
    params = dict(request.query_params)
    params.setdefault("since", params.get("range") or "")
    if not params["since"]:
        params.pop("since")
    return syslog_search.SyslogFilter.from_params(params)


@router.get("/syslog", tags=["syslog"])
def syslog(request: Request, db: Database = Depends(get_db), limit: int = Query(200, le=5000),
           before_id: Optional[int] = None):
    f = _syslog_filter(request)
    return syslog_search.search(db, f, limit, before_id)


@router.get("/syslog/count", tags=["syslog"])
def syslog_count(request: Request, db: Database = Depends(get_db)):
    return {"count": syslog_search.count(db, _syslog_filter(request))}


@router.get("/syslog/histogram", tags=["syslog"])
def syslog_histogram(request: Request, db: Database = Depends(get_db), buckets: int = Query(60, ge=5, le=500)):
    f = _syslog_filter(request)
    if f.start is None:
        f.start = time.time() - 86400
    return syslog_search.histogram(db, f, buckets)


@router.get("/syslog/top", tags=["syslog"])
def syslog_top(request: Request, field: str = "host", db: Database = Depends(get_db),
               limit: int = Query(10, le=100)):
    try:
        return syslog_search.top(db, _syslog_filter(request), field, limit)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


# ======================================================================= alerts
@router.get("/alerts", tags=["alerts"])
def list_alerts(db: Database = Depends(get_db), state: Optional[str] = None, limit: int = Query(200, le=5000)):
    sql = ("SELECT alerts.*, alert_rules.name AS rule_name FROM alerts "
           "LEFT JOIN alert_rules ON alert_rules.id = alerts.rule_id")
    params: list[Any] = []
    if state:
        sql += " WHERE alerts.state = ?"
        params.append(state)
    else:
        sql += " WHERE alerts.state != 'pending'"
    sql += " ORDER BY CASE alerts.state WHEN 'firing' THEN 0 ELSE 1 END, alerts.started_at DESC LIMIT ?"
    return db.query(sql, [*params, limit])


@router.post("/alerts/ack-all", tags=["alerts"])
def ack_all_alerts(body: AckIn, db: Database = Depends(get_db)):
    """Acknowledge every firing alert that is not acknowledged yet."""
    cur = db.execute("UPDATE alerts SET acknowledged = 1, ack_by = ?, ack_at = ? "
                     "WHERE state = 'firing' AND acknowledged = 0", (body.by, time.time()))
    count = cur.rowcount or 0
    if count:
        db.log_event("alert.ack", f"Acknowledged {count} alert{'' if count == 1 else 's'}"
                     + (f" ({body.by})" if body.by else ""), "info")
    return {"acknowledged": count}


@router.post("/alerts/{alert_id}/ack", tags=["alerts"])
def ack_alert(alert_id: int, body: AckIn, db: Database = Depends(get_db)):
    if not db.one("SELECT 1 FROM alerts WHERE id = ?", (alert_id,)):
        raise _not_found("alert")
    db.update("alerts", alert_id, {"acknowledged": 1, "ack_by": body.by, "ack_at": time.time()})
    return db.one("SELECT * FROM alerts WHERE id = ?", (alert_id,))


@router.post("/alerts/evaluate", tags=["alerts"])
async def evaluate(monitor=Depends(get_monitor)):
    return await monitor.evaluate_alerts()


@router.get("/rules", tags=["alerts"])
def list_rules(db: Database = Depends(get_db)):
    return [services.public_rule(r) for r in db.query("SELECT * FROM alert_rules ORDER BY name COLLATE NOCASE")]


@router.post("/rules", status_code=201, tags=["alerts"])
def create_rule(body: RuleIn, db: Database = Depends(get_db)):
    return services.public_rule(_guard(services.create_rule, db, body.model_dump()))


@router.get("/rules/{rule_id}", tags=["alerts"])
def get_rule(rule_id: int, db: Database = Depends(get_db)):
    rule = db.one("SELECT * FROM alert_rules WHERE id = ?", (rule_id,))
    if not rule:
        raise _not_found("rule")
    return services.public_rule(rule)


@router.patch("/rules/{rule_id}", tags=["alerts"])
def patch_rule(rule_id: int, body: RulePatch, db: Database = Depends(get_db)):
    return services.public_rule(_guard(services.update_rule, db, rule_id, _patch(body)))


@router.delete("/rules/{rule_id}", status_code=204, tags=["alerts"])
def delete_rule(rule_id: int, db: Database = Depends(get_db)):
    db.execute("DELETE FROM alert_rules WHERE id = ?", (rule_id,))


@router.get("/channels", tags=["alerts"])
def list_channels(db: Database = Depends(get_db)):
    return [services.public_channel(c) for c in db.query("SELECT * FROM channels ORDER BY name")]


@router.post("/channels", status_code=201, tags=["alerts"])
def create_channel(body: ChannelIn, db: Database = Depends(get_db)):
    return services.public_channel(_guard(services.create_channel, db, body.model_dump()))


@router.patch("/channels/{channel_id}", tags=["alerts"])
def patch_channel(channel_id: int, body: ChannelPatch, db: Database = Depends(get_db)):
    return services.public_channel(_guard(services.update_channel, db, channel_id, _patch(body)))


@router.delete("/channels/{channel_id}", status_code=204, tags=["alerts"])
def delete_channel(channel_id: int, db: Database = Depends(get_db)):
    db.execute("DELETE FROM channels WHERE id = ?", (channel_id,))


@router.post("/channels/{channel_id}/test", tags=["alerts"])
async def test_channel(channel_id: int, request: Request, db: Database = Depends(get_db)):
    from .alerting.notify import send

    channel = db.one("SELECT * FROM channels WHERE id = ?", (channel_id,))
    if not channel:
        raise _not_found("channel")
    alert = {"id": 0, "fingerprint": "test", "subject": "SNMPathy test notification", "severity": "info",
             "state": "firing", "message": "If you can read this, the channel works.", "started_at": time.time()}
    try:
        await send(channel, "firing", alert, {"name": "Test"}, request.app.state.settings)
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True}


# ================================================================== maintenance
@router.get("/maintenance", tags=["maintenance"])
def list_maintenance(db: Database = Depends(get_db), active: bool = False):
    sql = ("SELECT maintenance.*, devices.name AS device_name, checks.name AS check_name FROM maintenance "
           "LEFT JOIN devices ON devices.id = maintenance.device_id "
           "LEFT JOIN checks ON checks.id = maintenance.check_id")
    params: list[Any] = []
    if active:
        now = time.time()
        sql += " WHERE starts_at <= ? AND ends_at > ?"
        params = [now, now]
    return db.query(sql + " ORDER BY starts_at DESC", params)


@router.post("/maintenance", status_code=201, tags=["maintenance"])
def create_maintenance(body: MaintenanceIn, db: Database = Depends(get_db)):
    now = time.time()
    starts = body.starts_at or now
    ends = body.ends_at or (starts + (body.duration_minutes or 60) * 60)
    if ends <= starts:
        raise HTTPException(422, "ends_at must be after starts_at")
    mid = db.insert("maintenance", {"name": body.name, "device_id": body.device_id, "check_id": body.check_id,
                                    "starts_at": starts, "ends_at": ends, "created_at": now})
    return db.one("SELECT * FROM maintenance WHERE id = ?", (mid,))


@router.delete("/maintenance/{mid}", status_code=204, tags=["maintenance"])
def delete_maintenance(mid: int, db: Database = Depends(get_db)):
    db.execute("DELETE FROM maintenance WHERE id = ?", (mid,))


# ====================================================================== reports
@router.get("/reports/uptime.csv", tags=["reports"], response_class=PlainTextResponse)
def uptime_csv(db: Database = Depends(get_db), range: str = "30d", start: Optional[float] = None,
               end: Optional[float] = None, device_id: Optional[int] = None):
    s, e = _time_range(range, start, end, "30d")
    rows = reports.uptime_report(db, s, e, device_id=device_id)
    return PlainTextResponse(
        reports.report_csv(rows), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="uptime-{time.strftime("%Y%m%d")}.csv"'},
    )


@router.get("/reports/top", tags=["reports"])
def top_metrics(db: Database = Depends(get_db), key: str = "cpu.avg", limit: int = Query(10, le=100)):
    """Devices/instances with the highest current value of a metric (e.g. busiest interfaces)."""
    return db.query(
        "SELECT metrics.*, devices.name AS device_name FROM metrics JOIN devices ON devices.id = metrics.device_id "
        "WHERE metrics.key = ? AND metrics.last_value IS NOT NULL AND metrics.enabled = 1 "
        "ORDER BY metrics.last_value DESC LIMIT ?",
        (key, limit),
    )


# ========================================================================= misc
@router.get("/status-page", tags=["public"])
def status_page(db: Database = Depends(get_db)):
    """Public status summary of checks flagged ``public`` (no authentication required)."""
    now = time.time()
    out = []
    for check in db.query("SELECT * FROM checks WHERE public = 1 AND enabled = 1 ORDER BY name"):
        out.append({
            "name": check["name"],
            "state": check["state"],
            "uptime_30d": reports.availability(db, check, now - 30 * 86400, now, now)["uptime_pct"],
            "daily": reports.daily_bars(db, check, 90, now),
        })
    return {"generated_at": now, "checks": out}


@router.get("/system/backup", dependencies=[Depends(require_admin)], tags=["system"])
def download_backup(request: Request, db: Database = Depends(get_db)):
    """A full backup (database and settings) as a zip, to restore here or on another SNMPathy."""
    import os
    import socket
    import tempfile

    from fastapi.responses import FileResponse
    from starlette.background import BackgroundTask

    from .backup import make_backup

    settings = request.app.state.settings
    fd, tmp = tempfile.mkstemp(prefix="snmpathy-backup-", suffix=".zip")
    os.close(fd)
    try:
        make_backup(settings.database, tmp, getattr(settings, "config_path", "") or None)
    except Exception:
        os.unlink(tmp)
        raise
    name = f"snmpathy-backup-{socket.gethostname()}-{time.strftime('%Y%m%d-%H%M')}.zip"
    db.log_event("system.backup", f"Full backup downloaded ({os.path.getsize(tmp):,} bytes)", "info")
    return FileResponse(tmp, filename=name, media_type="application/zip",
                        background=BackgroundTask(lambda: os.path.exists(tmp) and os.unlink(tmp)))


@router.post("/system/restore", dependencies=[Depends(require_admin)], tags=["system"])
async def upload_restore(request: Request, db: Database = Depends(get_db)):
    """Check an uploaded backup, stage it and restart SNMPathy, which restores it before it starts."""
    import asyncio
    import os
    import shutil
    import tempfile

    from .backup import BackupError, stage_restore

    form = await request.form()
    upload = form.get("backup")
    if upload is None or not hasattr(upload, "file"):
        raise HTTPException(422, "send the backup file as 'backup'")
    fd, tmp = tempfile.mkstemp(prefix="snmpathy-restore-", suffix=".zip")
    try:
        with os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(upload.file, out, 1 << 20)
        try:
            manifest = await asyncio.to_thread(stage_restore, request.app.state.settings, tmp)
        except BackupError as exc:
            raise HTTPException(422, str(exc))
    finally:
        os.path.exists(tmp) and os.unlink(tmp)
    db.log_event("system.restore", f"Backup of {manifest.get('hostname', '?')} (SNMPathy {manifest.get('version')}) "
                 "staged: SNMPathy restarts to restore it", "warning")
    restart = getattr(request.app.state, "restart", None) or getattr(request.app.state, "stop_for_restart", None)
    if restart is not None:
        asyncio.get_running_loop().call_later(1.0, restart)  # after this answer has been sent
    return {"staged": True, "restarting": restart is not None, "manifest": manifest}


@router.get("/export", dependencies=[Depends(require_admin)], tags=["system"])
def export(db: Database = Depends(get_db)):
    return services.export_config(db)


@router.post("/import", dependencies=[Depends(require_admin)], tags=["system"])
def import_(data: dict[str, Any], db: Database = Depends(get_db)):
    try:
        return services.import_config(db, data)
    except (ValidationError, KeyError, TypeError) as exc:
        raise HTTPException(422, f"invalid import: {exc}")


# =================================================================== dashboards
class DashboardIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = ""
    config: dict[str, Any] = {}
    position: Optional[int] = None


class DashboardPatch(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    config: Optional[dict[str, Any]] = None
    position: Optional[int] = None


class PanelQuery(BaseModel):
    panel: dict[str, Any]
    range: str = "24h"
    start: Optional[float] = None
    end: Optional[float] = None
    scope: Optional[dict[str, Any]] = None  # the dashboard's device group: {"tag", "site", "devices"}


class ClusterIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = ""
    tag: str = ""
    site: str = ""
    devices: list[str] = []


@router.get("/dashboards", tags=["dashboards"])
def list_dashboards(db: Database = Depends(get_db)):
    return [dashboards.public_dashboard(d) for d in db.query("SELECT * FROM dashboards ORDER BY position, name")]


@router.post("/dashboards", status_code=201, tags=["dashboards"])
def create_dashboard(body: DashboardIn, db: Database = Depends(get_db)):
    values = body.model_dump(exclude_none=True)
    try:
        return dashboards.save_dashboard(db, values)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@router.get("/dashboards/{ref}", tags=["dashboards"])
def get_dashboard(ref: str, db: Database = Depends(get_db)):
    row = db.one("SELECT * FROM dashboards WHERE id = ? OR slug = ?", (int(ref) if ref.isdigit() else -1, ref))
    if not row:
        raise _not_found("dashboard")
    return dashboards.public_dashboard(row)


@router.patch("/dashboards/{dashboard_id}", tags=["dashboards"])
def patch_dashboard(dashboard_id: int, body: DashboardPatch, db: Database = Depends(get_db)):
    try:
        return dashboards.save_dashboard(db, body.model_dump(exclude_unset=True), dashboard_id)
    except KeyError:
        raise _not_found("dashboard")
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@router.delete("/dashboards/{dashboard_id}", status_code=204, tags=["dashboards"])
def delete_dashboard(dashboard_id: int, db: Database = Depends(get_db)):
    db.execute("DELETE FROM dashboards WHERE id = ?", (dashboard_id,))


@router.post("/dashboards/{dashboard_id}/duplicate", status_code=201, tags=["dashboards"])
def duplicate_dashboard(dashboard_id: int, db: Database = Depends(get_db)):
    row = db.one("SELECT * FROM dashboards WHERE id = ?", (dashboard_id,))
    if not row:
        raise _not_found("dashboard")
    d = dashboards.public_dashboard(row)
    return dashboards.save_dashboard(db, {"name": f"{d['name']} (copy)", "description": d["description"],
                                          "config": d["config"]})


@router.post("/dashboards/cluster", status_code=201, tags=["dashboards"])
def create_cluster_dashboard(body: ClusterIn, db: Database = Depends(get_db)):
    """A Nagios-style cluster dashboard for one group of devices (by tag, site and/or device list)."""
    from . import hud

    scope = {k: v for k, v in {"tag": body.tag.strip(), "site": body.site.strip(),
                               "devices": [d.strip() for d in body.devices if d.strip()]}.items() if v}
    if not scope:
        raise HTTPException(422, "pick a tag, a site or some devices for the group")
    found = hud.scope_device_ids(db, scope) or set()
    if not found:
        raise HTTPException(422, "no devices match that group")
    description = body.description or f"Cluster of {len(found)} device{'s' if len(found) != 1 else ''}: {hud.describe_scope(scope)}"
    return dashboards.save_dashboard(db, {"name": body.name, "description": description,
                                          "config": hud.cluster_config(scope)})


@router.post("/dashboards/reset", tags=["dashboards"])
def reset_dashboards(db: Database = Depends(get_db)):
    """Re-create any built-in dashboard that was deleted."""
    db.execute("DELETE FROM meta WHERE key IN ('dashboards_seeded', 'hud_seeded', 'logs_dashboard_seeded')")
    return {"created": dashboards.seed_dashboards(db)}


@router.get("/metric-keys", tags=["metrics"])
def metric_keys(db: Database = Depends(get_db)):
    from .snmp.mibs import METRIC_INFO

    keys = {r["key"]: r["n"] for r in db.query("SELECT key, COUNT(*) AS n FROM metrics GROUP BY key")}
    out = [{"key": k, "name": METRIC_INFO.get(k, {}).get("name", k), "unit": METRIC_INFO.get(k, {}).get("unit", ""),
            "series": keys.get(k, 0)} for k in sorted(set(keys) | set(METRIC_INFO))]
    return out


@router.get("/panel-types", tags=["dashboards"])
def panel_types():
    return dashboards.PANEL_TYPES


@router.post("/panel-data", tags=["dashboards"])
def panel_data(body: PanelQuery, db: Database = Depends(get_db)):
    """Data for one dashboard panel (used by the built-in dashboards)."""
    s, e = _time_range(body.range, body.start, body.end)
    return dashboards.panel_data(db, body.panel, s, e, body.scope)


@router.post("/query", tags=["dashboards"])
def query_series(target: dict[str, Any], db: Database = Depends(get_db), range: str = "24h",
                 start: Optional[float] = None, end: Optional[float] = None):
    """Resolve a dashboard target (see ``snmpathy.dashboards``) into time series."""
    s, e = _time_range(range, start, end)
    return {"start": s, "end": e, "series": dashboards.query_target(db, target, s, e)}


# ===================================================================== reporting
class ScheduleIn(BaseModel):
    name: str
    report: Literal["uptime", "health", "bandwidth", "syslog", "alerts"]
    range: str = ""
    frequency: Literal["daily", "weekly", "monthly"] = "weekly"
    hour: int = Field(7, ge=0, le=23)
    weekday: int = Field(0, ge=0, le=6)
    monthday: int = Field(1, ge=1, le=28)
    options: dict[str, Any] = {}
    channels: list[int] = []
    enabled: bool = True


@router.get("/report-types", tags=["reports"])
def report_types():
    return reporting.REPORT_TYPES


@router.get("/reports/{report}", tags=["reports"])
def build_report(report: str, db: Database = Depends(get_db), range: str = "7d", start: Optional[float] = None,
                 end: Optional[float] = None, device_id: Optional[int] = None, tag: Optional[str] = None,
                 format: Literal["json", "csv"] = "json", section: Optional[int] = None):
    if report not in reporting.REPORT_TYPES:
        raise _not_found("report")
    data = reporting.build(db, report, range, start, end, device_id=device_id, tag=tag)
    if format == "csv":
        return PlainTextResponse(
            reporting.to_csv(data, section), media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{report}-{time.strftime("%Y%m%d")}.csv"'})
    return data


@router.get("/report-schedules", tags=["reports"])
def list_schedules(db: Database = Depends(get_db)):
    from .db import loads

    return [{**r, "options": loads(r["options"], {}), "channels": loads(r["channels"], [])}
            for r in db.query("SELECT * FROM report_schedules ORDER BY name")]


@router.post("/report-schedules", status_code=201, tags=["reports"])
def create_schedule(body: ScheduleIn, db: Database = Depends(get_db)):
    import json as _json

    values = body.model_dump()
    values["range"] = values["range"] or scheduled.default_range(values["frequency"])
    values["options"] = _json.dumps(values["options"])
    values["channels"] = _json.dumps(values["channels"])
    values["enabled"] = int(values["enabled"])
    values["created_at"] = time.time()
    sid = db.insert("report_schedules", values)
    return db.one("SELECT * FROM report_schedules WHERE id = ?", (sid,))


@router.patch("/report-schedules/{sid}", tags=["reports"])
def patch_schedule(sid: int, body: dict[str, Any], db: Database = Depends(get_db)):
    import json as _json

    allowed = {"name", "report", "range", "frequency", "hour", "weekday", "monthday", "options", "channels", "enabled"}
    values = {k: (_json.dumps(v) if isinstance(v, (dict, list)) else (int(v) if isinstance(v, bool) else v))
              for k, v in body.items() if k in allowed}
    db.update("report_schedules", sid, values)
    return db.one("SELECT * FROM report_schedules WHERE id = ?", (sid,))


@router.delete("/report-schedules/{sid}", status_code=204, tags=["reports"])
def delete_schedule(sid: int, db: Database = Depends(get_db)):
    db.execute("DELETE FROM report_schedules WHERE id = ?", (sid,))


@router.post("/report-schedules/{sid}/send", tags=["reports"])
async def send_schedule_now(sid: int, request: Request, db: Database = Depends(get_db)):
    schedule = db.one("SELECT * FROM report_schedules WHERE id = ?", (sid,))
    if not schedule:
        raise _not_found("schedule")
    return await scheduled.deliver(db, schedule, request.app.state.settings)


# ======================================================================= scans
class ScanV3User(BaseModel):
    user: str
    auth_proto: str = "sha"
    auth_key: str = ""
    priv_proto: str = "aes"
    priv_key: str = ""
    context: str = ""


class ScanOptionsIn(BaseModel):
    communities: list[str] = ["public"]
    v3: list[ScanV3User] = []
    snmp: bool = True
    snmp_port: int = Field(161, ge=1, le=65535)
    ping: bool = True
    tcp_ports: list[int] = []
    timeout: float = Field(1.5, gt=0, le=30)
    concurrency: int = Field(64, ge=1, le=512)
    resolve_dns: bool = True
    snmp_only_if_alive: bool = False
    exclude: str = ""
    auto_add: Literal["none", "snmp", "alive"] = "none"
    add_ping_check: bool = True
    tags: list[str] = ["discovered"]
    location: str = ""
    poll_interval: int = Field(300, ge=10, le=86400)
    avail_mode: Literal["any", "all", "quorum", "snmp", "checks"] = "any"


class ScanIn(BaseModel):
    name: str = ""
    targets: str = Field(min_length=1)
    options: ScanOptionsIn = ScanOptionsIn()
    interval: int = Field(0, ge=0, le=30 * 86400)
    collector_id: Optional[int] = None
    start: bool = True


class ScanPatch(BaseModel):
    name: Optional[str] = None
    targets: Optional[str] = None
    options: Optional[dict[str, Any]] = None
    interval: Optional[int] = Field(None, ge=0, le=30 * 86400)
    collector_id: Optional[int] = None
    start: bool = False  # run it straight after saving


class ScanAddIn(BaseModel):
    ips: Optional[list[str]] = None
    mode: Literal["snmp", "alive"] = "alive"


def _scans(request: Request):
    return request.app.state.scans


def _public_scan(db: Database, scan: dict[str, Any], results: bool = False) -> dict[str, Any]:
    from .scanner import public_options
    from .db import loads

    from .scanner import found_new_counts

    out = dict(scan)
    out["options"] = public_options(loads(scan["options"], {}))
    # Latest run: hosts that were not devices yet (the list's "Found"); added_last is its "Added".
    out["found_new"] = found_new_counts(db, scan["id"]).get(scan["id"], 0)
    if results:
        rows = db.query("SELECT scan_results.*, devices.name AS device_name FROM scan_results "
                        "LEFT JOIN devices ON devices.id = scan_results.device_id WHERE scan_id = ? ORDER BY id",
                        (scan["id"],))
        for r in rows:
            r["open_ports"] = loads(r["open_ports"], [])
        import ipaddress

        def order(r):
            try:
                return (0, int(ipaddress.ip_address(r["ip"])), "")
            except ValueError:
                return (1, 0, r["ip"])
        out["results"] = sorted(rows, key=order)
    return out


@router.post("/scans/preview", tags=["scans"])
def preview_scan(body: dict[str, Any]):
    """Validate targets and report how many addresses a scan would probe."""
    from .scanner import TargetError, expand_targets

    try:
        hosts = expand_targets(str(body.get("targets") or ""), str(body.get("exclude") or ""))
    except TargetError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"count": len(hosts), "first": hosts[:5], "last": hosts[-3:] if len(hosts) > 5 else []}


@router.get("/ui/status", tags=["system"])
def ui_status(request: Request, since: float = 0, db: Database = Depends(get_db)):
    """For open pages: the sidebar counts and alerts that fired after ``since`` (server time).

    ``server_muted_until``: the tray's "Mute alerts", which only browsers on the server itself obey.
    """
    from .adminauth import is_local

    now = time.time()
    counts = services.attention_counts(db)
    fresh = services.new_alerts(db, since) if since > 0 else []
    muted = services.server_mute_until(db, now) if is_local(request) else 0
    return {"now": now, "alerts": counts["alerts"], "collectors_offline": counts["collectors"], "new_alerts": fresh,
            "server_muted_until": muted}


@router.delete("/ui/mute", dependencies=[Depends(require_local)], tags=["system"])
def ui_unmute(db: Database = Depends(get_db)):
    """Unmute what the tray muted (from a browser on the server itself)."""
    services.set_server_mute(db, None)
    return {"server_muted_until": 0}


@router.get("/scans", tags=["scans"])
def list_scans(request: Request, db: Database = Depends(get_db)):
    return [_public_scan(db, s) for s in db.query("SELECT * FROM scans ORDER BY created_at DESC")]


@router.post("/scans", status_code=201, tags=["scans"])
async def create_scan(body: ScanIn, request: Request, db: Database = Depends(get_db)):
    from .scanner import TargetError

    if body.collector_id and not db.one("SELECT 1 FROM collectors WHERE id = ?", (body.collector_id,)):
        raise HTTPException(422, "collector does not exist")
    manager = _scans(request)
    try:
        scan = manager.create({"name": body.name, "targets": body.targets, "options": body.options.model_dump(),
                               "interval": body.interval, "collector_id": body.collector_id})
    except (TargetError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from exc
    if body.start:
        scan = manager.start(scan["id"])
    return _public_scan(db, scan)


@router.get("/scans/{scan_id}", tags=["scans"])
def get_scan(scan_id: int, request: Request, db: Database = Depends(get_db)):
    scan = db.one("SELECT * FROM scans WHERE id = ?", (scan_id,))
    if not scan:
        raise _not_found("scan")
    return {**_public_scan(db, scan, results=True), "running": _scans(request).is_running(scan_id)}


@router.patch("/scans/{scan_id}", tags=["scans"])
async def patch_scan(scan_id: int, body: ScanPatch, request: Request, db: Database = Depends(get_db)):
    """Change a scan's settings (they apply to the next run); ``start`` runs it straight away."""
    from .scanner import TargetError

    manager = _scans(request)
    values = body.model_dump(exclude_unset=True)
    start = values.pop("start", False)
    try:
        scan = manager.update(scan_id, values)
    except KeyError as exc:
        raise _not_found("scan") from exc
    except (TargetError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from exc
    if start:
        scan = manager.start(scan_id)
    return _public_scan(db, scan)


@router.post("/scans/{scan_id}/run", tags=["scans"])
async def run_scan(scan_id: int, request: Request, db: Database = Depends(get_db)):
    try:
        return _public_scan(db, _scans(request).start(scan_id))
    except KeyError as exc:
        raise _not_found("scan") from exc


@router.post("/scans/{scan_id}/cancel", tags=["scans"])
async def cancel_scan(scan_id: int, request: Request):
    return {"cancelled": _scans(request).cancel(scan_id)}


@router.post("/scans/{scan_id}/add", tags=["scans"])
async def add_scan_results(scan_id: int, body: ScanAddIn, request: Request):
    try:
        added = _scans(request).add(scan_id, ips=body.ips, mode=body.mode)
    except KeyError as exc:
        raise _not_found("scan") from exc
    monitor = request.app.state.monitor
    if monitor:
        for a in added:
            monitor.reschedule_device(a["device_id"])
    return {"added": len(added), "devices": added}


@router.delete("/scans/{scan_id}", status_code=204, tags=["scans"])
async def delete_scan(scan_id: int, request: Request):
    _scans(request).delete(scan_id)


# ============================================================ passive results
class PassiveResult(BaseModel):
    """NRDP/NSCA-style result. Identify the check by id, or by host + service names."""
    check_id: Optional[int] = None
    host: str = ""
    service: str = ""
    state: int = Field(0, ge=0, le=3, description="0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN")
    output: str = ""
    timestamp: Optional[float] = None


class PassiveIn(BaseModel):
    results: list[PassiveResult] = Field(min_length=1, max_length=5000)


def _passive_check(db: Database, r: PassiveResult) -> dict[str, Any] | None:
    if r.check_id:
        return db.one("SELECT * FROM checks WHERE id = ? AND type = 'passive'", (r.check_id,))
    rows = db.query(
        "SELECT checks.* FROM checks LEFT JOIN devices ON devices.id = checks.device_id "
        "WHERE checks.type = 'passive' AND lower(checks.name) = lower(?)", (r.service,))
    host = r.host.lower()
    for c in rows:
        dev = db.one("SELECT name, hostname FROM devices WHERE id = ?", (c["device_id"],)) if c["device_id"] else None
        names = {c["target"].lower()} | ({dev["name"].lower(), dev["hostname"].lower()} if dev else set())
        if not host or host in names:
            return c
    return None


@router.post("/passive", tags=["checks"])
def submit_passive(body: PassiveIn, request: Request, db: Database = Depends(get_db)):
    """Submit passive check results (like Nagios NRDP). Unknown checks are reported back, not created."""
    from .checks.probes import parse_plugin_output
    from .checks.runner import record_result

    accepted, unknown = 0, []
    for r in body.results:
        check = _passive_check(db, r)
        if not check:
            unknown.append({"host": r.host, "service": r.service, "check_id": r.check_id})
            continue
        result = parse_plugin_output(r.output or ["OK", "WARNING", "CRITICAL", "UNKNOWN"][r.state], r.state)
        updated = record_result(db, check, result, now=min(r.timestamp or time.time(), time.time()))
        accepted += 1
        monitor = request.app.state.monitor
        if monitor and updated.get("transition"):
            monitor._alert_wakeup.set()
    return {"accepted": accepted, "unknown": unknown}


# ================================================================== autostart
class AutostartIn(BaseModel):
    enabled: bool


@router.get("/system/autostart", dependencies=[Depends(require_admin)], tags=["system"])
def get_autostart(request: Request):
    """Whether SNMPathy starts automatically when the current user logs in."""
    from . import autostart

    return autostart.status(request.app.state.settings)


@router.put("/system/autostart", dependencies=[Depends(require_admin)], tags=["system"])
def put_autostart(body: AutostartIn, request: Request):
    from . import autostart

    try:
        return autostart.set_enabled(body.enabled, request.app.state.settings)
    except (autostart.AutostartError, OSError) as exc:
        raise HTTPException(422, f"could not change autostart: {exc}") from exc


# ================================================================ brand tags
class BrandTagsIn(BaseModel):
    enabled: bool


@router.get("/system/brand-tags", tags=["system"])
def get_brand_tags(db: Database = Depends(get_db)):
    """Whether devices are tagged with their brand when discovery detects it."""
    from . import brands

    from . import macvendor

    return {"enabled": brands.enabled(db),
            "tagged": db.scalar("SELECT COUNT(*) FROM devices WHERE brand_tag != ''") or 0,
            "maker_list": macvendor.status()}


@router.put("/system/brand-tags", tags=["system"])
def put_brand_tags(body: BrandTagsIn, db: Database = Depends(get_db)):
    """Turn brand tagging on or off; turning it on tags existing devices straight away."""
    from . import brands

    brands.set_enabled(db, body.enabled)
    result = brands.tag_all(db) if body.enabled else {"tagged": 0, "brands": {}}
    return {"enabled": body.enabled, **result}


@router.post("/system/brand-tags/apply", tags=["system"])
async def apply_brand_tags(request: Request, db: Database = Depends(get_db)):
    """Ask devices without SNMP for their model, then tag devices with a known brand that were not
    tagged yet (works even when tagging is switched off)."""
    import asyncio

    from . import brands

    identified = await brands.identify_existing(db)
    monitor = getattr(request.app.state, "monitor", None)
    arp_entries = 0
    if monitor is not None:
        try:
            arp_entries = await monitor.refresh_router_arp()
        except Exception:  # routers unreachable: tag with what is known
            pass
    return {**await asyncio.to_thread(brands.tag_all, db, True), "identified": identified, "arp_entries": arp_entries}


@router.post("/system/maker-list/refresh", tags=["system"])
async def refresh_maker_list(db: Database = Depends(get_db)):
    """Download Wireshark's maker list now, look known MACs up again and tag what is new."""
    import asyncio

    from . import brands, macvendor

    try:
        status = await asyncio.to_thread(macvendor.refresh_wireshark, True)
    except OSError as exc:
        raise HTTPException(502, str(exc))
    changed = await asyncio.to_thread(brands.reresolve_vendors, db)
    tagged = await asyncio.to_thread(brands.tag_all, db, True)
    return {"maker_list": status, "changed": changed, **tagged}


# =================================================================== server admin passcode
class PasscodeIn(BaseModel):
    passcode: str = Field(..., min_length=1, max_length=200)


@router.get("/system/admin-passcode", tags=["system"])
def get_admin_passcode(request: Request, db: Database = Depends(get_db)):
    """Whether a Server admin passcode is set, and how this request may use Server admin."""
    from . import adminauth

    return {"set": adminauth.passcode_set(db), **adminauth.access(request), "local": adminauth.is_local(request),
            "timeout_minutes": adminauth.timeout_minutes(db)}


@router.put("/system/admin-passcode", dependencies=[Depends(require_local)], tags=["system"])
def put_admin_passcode(body: PasscodeIn, db: Database = Depends(get_db)):
    """Set or change the passcode for Server admin in browsers elsewhere (only on the server itself)."""
    from . import adminauth

    try:
        adminauth.set_passcode(db, body.passcode)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    db.log_event("admin.passcode", "Server admin passcode set", "info")
    return {"set": True}


@router.delete("/system/admin-passcode", dependencies=[Depends(require_local)], tags=["system"])
def delete_admin_passcode(db: Database = Depends(get_db)):
    """Remove the passcode: Server admin is then only available on the server itself."""
    from . import adminauth

    adminauth.clear_passcode(db)
    db.log_event("admin.passcode", "Server admin passcode removed", "info")
    return {"set": False}


class TimeoutIn(BaseModel):
    minutes: int


@router.put("/system/admin-timeout", dependencies=[Depends(require_local)], tags=["system"])
def put_admin_timeout(body: TimeoutIn, db: Database = Depends(get_db)):
    """Minutes without use before Server admin locks again in other browsers (only on the server itself)."""
    from . import adminauth

    try:
        adminauth.set_timeout(db, body.minutes)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    db.log_event("admin.passcode", f"Server admin now locks after {body.minutes} minutes without use", "info")
    return {"minutes": body.minutes}


@router.get("/system/edit-passcode", tags=["system"])
def get_edit_passcode(request: Request, db: Database = Depends(get_db)):
    """Whether an edit passcode is set (browsers off the server are view only without it)."""
    from . import adminauth

    return {"set": adminauth.passcode_set(db, "edit"), **adminauth.edit_access(request)}


@router.put("/system/edit-passcode", dependencies=[Depends(require_admin)], tags=["system"])
def put_edit_passcode(body: PasscodeIn, db: Database = Depends(get_db)):
    """Set or change the passcode for making changes from browsers elsewhere (Server admin only)."""
    from . import adminauth

    try:
        adminauth.set_passcode(db, body.passcode, kind="edit")
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    if adminauth.passcode_set(db) and adminauth.check_passcode(db, body.passcode):
        adminauth.clear_passcode(db, "edit")
        raise HTTPException(422, "use a different passcode from the Server admin passcode")
    db.log_event("admin.passcode", "Edit passcode set: other computers are view only until unlocked", "info")
    return {"set": True}


@router.delete("/system/edit-passcode", dependencies=[Depends(require_admin)], tags=["system"])
def delete_edit_passcode(db: Database = Depends(get_db)):
    """Remove the edit passcode: every browser can make changes again."""
    from . import adminauth

    adminauth.clear_passcode(db, "edit")
    db.log_event("admin.passcode", "Edit passcode removed", "info")
    return {"set": False}


# =================================================================== web port
class WebPortIn(BaseModel):
    port: int = Field(..., ge=1, le=65535)


@router.put("/system/web-port", dependencies=[Depends(require_admin)], tags=["system"])
def put_web_port(body: WebPortIn, request: Request):
    """Save the web UI's port in snmpathy.yaml; it takes effect when SNMPathy restarts."""
    from . import webport

    settings = request.app.state.settings
    if body.port != settings.http_port and not webport.port_free(settings.http_host, body.port):
        raise HTTPException(409, f"port {body.port} is already in use by another program")
    path = webport.save_port(settings, body.port)
    if path is None:
        raise HTTPException(409, "no configuration file to save into: start SNMPathy with --config snmpathy.yaml")
    restart = getattr(request.app.state, "restart", None)
    return {"port": body.port, "saved_in": str(path), "can_restart": callable(restart)}


@router.post("/system/restart", dependencies=[Depends(require_admin)], tags=["system"])
def post_restart(request: Request):
    """Restart SNMPathy (the tray app only)."""
    restart = getattr(request.app.state, "restart", None)
    if not callable(restart):
        raise HTTPException(409, "only SNMPathy in the system tray can restart itself; restart the service instead")
    restart()
    return {"restarting": True}


# =================================================================== updates
@router.get("/system/update", tags=["system"])
def get_update(db: Database = Depends(get_db)):
    """This server's version, the latest published release, and whether it updates itself at start."""
    from . import __version__, selfupdate
    from .config import is_frozen

    out: dict[str, Any] = {"version": __version__, "frozen": is_frozen(), "latest": None, "available": False,
                           "auto": services.auto_update_enabled(db)}
    try:
        release = selfupdate.latest_release()
    except selfupdate.UpdateError as exc:
        return {**out, "error": str(exc)}
    if release is not None:
        out.update(latest=release.version, available=release.is_newer())
    return out


class AutoUpdateIn(BaseModel):
    enabled: bool


@router.put("/system/auto-update", dependencies=[Depends(require_admin)], tags=["system"])
def put_auto_update(body: AutoUpdateIn, db: Database = Depends(get_db)):
    """Update to the latest release automatically when SNMPathy starts (in the tray, executables)."""
    services.set_auto_update(db, body.enabled)
    db.log_event("system.update", "Automatic updates at start turned " + ("on" if body.enabled else "off"), "info")
    return {"auto": body.enabled}


@router.post("/system/update", dependencies=[Depends(require_admin)], tags=["system"])
def post_update():
    """Update this server's SNMPathy to the latest release (it restarts). Executable builds only."""
    import subprocess
    import sys

    from .config import is_frozen
    from .procutil import self_env

    if not is_frozen():
        raise HTTPException(409, "this server runs from a source checkout: update it with scripts/update")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen([sys.executable, "self-update", "--gui"], env=self_env(), creationflags=flags,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=not sys.platform.startswith("win"))
    return {"started": True}


# =================================================================== firewall
class FirewallIn(BaseModel):
    groups: list[str] = ["syslog"]
    remove: bool = False


@router.get("/system/firewall", dependencies=[Depends(require_admin)], tags=["system"])
def get_firewall(request: Request):
    """The host firewall backend and whether SNMPathy's ports are open."""
    from . import firewall

    return firewall.status(request.app.state.settings)


@router.post("/system/firewall", dependencies=[Depends(require_admin)], tags=["system"])
def post_firewall(body: FirewallIn, request: Request):
    """Add (or remove) inbound firewall rules for the selected listener groups."""
    from . import firewall

    try:
        return firewall.apply(request.app.state.settings, body.groups, remove=body.remove)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
