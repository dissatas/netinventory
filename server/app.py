"""NetInventory server: receives reports from agents, stores them in SQLite,
serves the web dashboard and runs network discovery scans by IP range."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import secrets
import socket
import sqlite3
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

VERSION = "1.1.0"

# ---------------------------------------------------------------- config ---
if getattr(sys, "frozen", False):  # PyInstaller exe
    BASE_DIR = Path(sys.executable).parent
    STATIC_DIR = Path(getattr(sys, "_MEIPASS", BASE_DIR)) / "static"
else:
    BASE_DIR = Path(__file__).parent
    STATIC_DIR = BASE_DIR / "static"

DATA_DIR = Path(os.environ.get("NETINV_DATA_DIR", BASE_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
CONFIG_FILE = DATA_DIR / "config.json"


def load_config() -> dict[str, Any]:
    cfg: dict[str, Any] = {}
    if CONFIG_FILE.exists():
        cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    changed = False
    if not cfg.get("agent_token"):
        cfg["agent_token"] = secrets.token_urlsafe(24)
        changed = True
    if not cfg.get("admin_user"):
        cfg["admin_user"] = "admin"
        changed = True
    if not cfg.get("admin_password"):
        cfg["admin_password"] = secrets.token_urlsafe(9)
        changed = True
    if changed:
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    # environment variables win over the file
    for key, env in (("agent_token", "NETINV_AGENT_TOKEN"),
                     ("admin_user", "NETINV_ADMIN_USER"),
                     ("admin_password", "NETINV_ADMIN_PASSWORD")):
        if os.environ.get(env):
            cfg[key] = os.environ[env]
    return cfg


CONFIG = load_config()
DB_PATH = DATA_DIR / "inventory.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS machines (
    machine_id   TEXT PRIMARY KEY,
    hostname     TEXT,
    ip           TEXT,
    all_ips      TEXT,
    mac          TEXT,
    os           TEXT,
    logged_user  TEXT,
    first_seen   TEXT,
    last_seen    TEXT,
    report       TEXT
);
CREATE TABLE IF NOT EXISTS software (
    machine_id   TEXT,
    name         TEXT,
    version      TEXT,
    publisher    TEXT,
    install_date TEXT
);
CREATE INDEX IF NOT EXISTS idx_sw_machine ON software(machine_id);
CREATE INDEX IF NOT EXISTS idx_sw_name ON software(name);
CREATE TABLE IF NOT EXISTS history (
    machine_id TEXT,
    at         TEXT,
    event      TEXT
);
CREATE TABLE IF NOT EXISTS discovered (
    ip        TEXT PRIMARY KEY,
    hostname  TEXT,
    ports     TEXT,
    guess     TEXT,
    last_seen TEXT
);
"""


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


with db() as _c:
    _c.executescript(SCHEMA)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ auth ---
security = HTTPBasic()


def require_admin(creds: HTTPBasicCredentials = Depends(security)) -> str:
    ok_user = secrets.compare_digest(creds.username, CONFIG["admin_user"])
    ok_pass = secrets.compare_digest(creds.password, CONFIG["admin_password"])
    if not (ok_user and ok_pass):
        raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": "Basic"})
    return creds.username


def require_agent(x_agent_token: str = Header(default="")) -> None:
    if not secrets.compare_digest(x_agent_token, CONFIG["agent_token"]):
        raise HTTPException(403, "Invalid agent token")


app = FastAPI(title="NetInventory", version=VERSION)


# ------------------------------------------------------------- analysis ---
def health_flags(r: dict[str, Any], last_seen: str | None) -> list[dict[str, str]]:
    """Return a list of {level, text} warnings about a machine's condition."""
    flags: list[dict[str, str]] = []
    for v in r.get("volumes") or []:
        size, free = v.get("size_gb") or 0, v.get("free_gb") or 0
        if size > 5 and free / size < 0.10:
            flags.append({"level": "bad", "text": f"ดิสก์ {v.get('name')} เหลือ {free:.0f} GB ({free / size:.0%})"})
        elif size > 5 and free / size < 0.20:
            flags.append({"level": "warn", "text": f"ดิสก์ {v.get('name')} เหลือน้อย {free:.0f} GB"})
    for d in r.get("disks") or []:
        h = (d.get("health") or "").lower()
        if h and h not in ("healthy", "ok", "passed"):
            flags.append({"level": "bad", "text": f"ฮาร์ดดิสก์ {d.get('model')} สถานะ {d.get('health')}"})
    total = (r.get("memory") or {}).get("total_gb") or 0
    if 0 < total < 7.5:
        flags.append({"level": "warn", "text": f"RAM {total:.0f} GB (ต่ำกว่า 8 GB)"})
    if not any((d.get("media") or "").upper() == "SSD" for d in r.get("disks") or []) and r.get("disks"):
        flags.append({"level": "warn", "text": "ไม่มี SSD"})
    osname = ((r.get("os") or {}).get("name") or "")
    if any(x in osname for x in ("Windows 7", "Windows 8", "Windows XP", "Windows Vista")):
        flags.append({"level": "bad", "text": "ระบบปฏิบัติการหมดอายุการสนับสนุน"})
    if "Windows" in osname and r.get("antivirus") == []:
        flags.append({"level": "warn", "text": "ไม่พบโปรแกรม Antivirus"})
    if last_seen:
        try:
            age = datetime.now(timezone.utc) - datetime.fromisoformat(last_seen)
            if age.days >= 7:
                flags.append({"level": "warn", "text": f"ไม่ได้รายงานมา {age.days} วัน"})
        except ValueError:
            pass
    return flags


def summarize(row: sqlite3.Row) -> dict[str, Any]:
    r = json.loads(row["report"] or "{}")
    cpu = (r.get("cpu") or [{}])[0]
    vols = r.get("volumes") or []
    disks = r.get("disks") or []
    return {
        "machine_id": row["machine_id"],
        "hostname": row["hostname"],
        "ip": row["ip"],
        "all_ips": json.loads(row["all_ips"] or "[]"),
        "mac": row["mac"],
        "os": row["os"],
        "logged_user": row["logged_user"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "manufacturer": (r.get("system") or {}).get("manufacturer"),
        "model": (r.get("system") or {}).get("model"),
        "serial": (r.get("system") or {}).get("serial"),
        "cpu": cpu.get("name"),
        "cpu_cores": cpu.get("cores"),
        "ram_gb": (r.get("memory") or {}).get("total_gb"),
        "disk_total_gb": round(sum(d.get("size_gb") or 0 for d in disks), 1),
        "disk_free_gb": round(sum(v.get("free_gb") or 0 for v in vols), 1),
        "disk_types": sorted({(d.get("media") or "?") for d in disks}),
        "gpu": ", ".join(g.get("name") or "" for g in r.get("gpu") or []),
        "software_count": len(r.get("software") or []),
        "collection": r.get("collection") or "agent",
        "flags": health_flags(r, row["last_seen"]),
    }


# --------------------------------------------------------------- agent API ---
@app.post("/api/report", dependencies=[Depends(require_agent)])
async def receive_report(request: Request) -> dict[str, Any]:
    raw = await request.body()
    try:
        r = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, f"Invalid JSON: {exc}")
    mid = str(r.get("machine_id") or r.get("hostname") or "").strip()
    if not mid:
        raise HTTPException(400, "machine_id required")

    client_ip = request.client.host if request.client else ""
    reported_ips = [ip for n in r.get("network") or [] for ip in (n.get("ipv4") or [])]
    ip = client_ip if client_ip in reported_ips or not reported_ips else reported_ips[0]
    if client_ip in ("127.0.0.1", "::1") and reported_ips:
        ip = reported_ips[0]
    if r.get("scanned_ip"):  # collected by the server's WMI scan: the IP we scanned is the truth
        ip = str(r["scanned_ip"])
        if ip not in reported_ips:
            reported_ips.append(ip)
    mac = next((n.get("mac") for n in r.get("network") or [] if n.get("mac")), "")
    os_name = " ".join(x for x in [(r.get("os") or {}).get("name"), (r.get("os") or {}).get("version")] if x)
    software = r.get("software") or []
    ts = now_iso()

    with db() as c:
        old = c.execute("SELECT report FROM machines WHERE machine_id=?", (mid,)).fetchone()
        events: list[str] = []
        if old is None:
            events.append("เพิ่มเครื่องใหม่เข้าระบบ")
        else:
            prev = json.loads(old["report"] or "{}")
            events += diff_reports(prev, r)
        c.execute(
            """INSERT INTO machines(machine_id, hostname, ip, all_ips, mac, os, logged_user, first_seen, last_seen, report)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(machine_id) DO UPDATE SET hostname=excluded.hostname, ip=excluded.ip,
                 all_ips=excluded.all_ips, mac=excluded.mac, os=excluded.os, logged_user=excluded.logged_user,
                 last_seen=excluded.last_seen, report=excluded.report""",
            (mid, r.get("hostname"), ip, json.dumps(reported_ips), mac, os_name,
             r.get("logged_user"), ts, ts, json.dumps(r, ensure_ascii=False)),
        )
        c.execute("DELETE FROM software WHERE machine_id=?", (mid,))
        c.executemany(
            "INSERT INTO software(machine_id,name,version,publisher,install_date) VALUES(?,?,?,?,?)",
            [(mid, s.get("name"), s.get("version"), s.get("publisher"), s.get("install_date"))
             for s in software if s.get("name")],
        )
        c.executemany("INSERT INTO history(machine_id, at, event) VALUES(?,?,?)",
                      [(mid, ts, e) for e in events])
    return {"ok": True, "machine_id": mid, "ip": ip, "changes": len(events)}


def diff_reports(prev: dict[str, Any], cur: dict[str, Any]) -> list[str]:
    """Human readable changes between two reports (hardware + software)."""
    ev: list[str] = []

    def key_sw(s): return (s.get("name") or "").strip()
    old_sw = {key_sw(s): s.get("version") for s in prev.get("software") or []}
    new_sw = {key_sw(s): s.get("version") for s in cur.get("software") or []}
    for n in sorted(set(new_sw) - set(old_sw)):
        ev.append(f"ติดตั้ง: {n} {new_sw[n] or ''}".strip())
    for n in sorted(set(old_sw) - set(new_sw)):
        ev.append(f"ถอนการติดตั้ง: {n}")
    for n in sorted(set(old_sw) & set(new_sw)):
        if old_sw[n] != new_sw[n]:
            ev.append(f"อัปเดต: {n} {old_sw[n]} → {new_sw[n]}")

    def cpu(r): return [c.get("name") for c in r.get("cpu") or []]
    def ram(r): return (r.get("memory") or {}).get("total_gb")
    def dsk(r): return sorted(f"{d.get('model')} {d.get('size_gb')}GB" for d in r.get("disks") or [])
    def gpu(r): return sorted(g.get("name") or "" for g in r.get("gpu") or [])
    for label, fn in (("CPU", cpu), ("RAM (GB)", ram), ("ดิสก์", dsk), ("การ์ดจอ", gpu)):
        if prev and fn(prev) != fn(cur):
            ev.append(f"ฮาร์ดแวร์เปลี่ยน – {label}: {fn(prev)} → {fn(cur)}")
    if (prev.get("os") or {}).get("build") != (cur.get("os") or {}).get("build") and prev:
        ev.append(f"OS เปลี่ยน: {(prev.get('os') or {}).get('build')} → {(cur.get('os') or {}).get('build')}")
    return ev[:200]


# --------------------------------------------------------- dashboard API ---
@app.get("/api/machines", dependencies=[Depends(require_admin)])
def list_machines() -> list[dict[str, Any]]:
    with db() as c:
        rows = c.execute("SELECT * FROM machines ORDER BY ip").fetchall()
    out = [summarize(r) for r in rows]
    out.sort(key=lambda m: _ip_key(m["ip"]))
    return out


def _ip_key(ip: str | None):
    try:
        return (0, int(ipaddress.ip_address(ip or "")))
    except ValueError:
        return (1, ip or "")


@app.get("/api/machines/{machine_id}", dependencies=[Depends(require_admin)])
def get_machine(machine_id: str) -> dict[str, Any]:
    with db() as c:
        row = c.execute("SELECT * FROM machines WHERE machine_id=?", (machine_id,)).fetchone()
        if not row:
            raise HTTPException(404, "not found")
        hist = c.execute("SELECT at, event FROM history WHERE machine_id=? ORDER BY rowid DESC LIMIT 300",
                         (machine_id,)).fetchall()
    return {"summary": summarize(row), "report": json.loads(row["report"] or "{}"),
            "history": [dict(h) for h in hist]}


@app.delete("/api/machines/{machine_id}", dependencies=[Depends(require_admin)])
def delete_machine(machine_id: str) -> dict[str, bool]:
    with db() as c:
        for t in ("machines", "software", "history"):
            c.execute(f"DELETE FROM {t} WHERE machine_id=?", (machine_id,))
    return {"ok": True}


@app.get("/api/software", dependencies=[Depends(require_admin)])
def search_software(q: str = "") -> list[dict[str, Any]]:
    """Software across all machines; grouped by name+version, with machines."""
    with db() as c:
        rows = c.execute(
            """SELECT s.name, s.version, s.publisher, m.machine_id, m.hostname, m.ip
               FROM software s JOIN machines m USING(machine_id)
               WHERE s.name LIKE ? OR s.publisher LIKE ?
               ORDER BY s.name COLLATE NOCASE, s.version LIMIT 20000""",
            (f"%{q}%", f"%{q}%"),
        ).fetchall()
    groups: dict[tuple, dict[str, Any]] = {}
    for r in rows:
        k = (r["name"], r["version"])
        g = groups.setdefault(k, {"name": r["name"], "version": r["version"],
                                  "publisher": r["publisher"], "machines": []})
        g["machines"].append({"machine_id": r["machine_id"], "hostname": r["hostname"], "ip": r["ip"]})
    return list(groups.values())


@app.get("/api/export.csv", dependencies=[Depends(require_admin)])
def export_csv() -> PlainTextResponse:
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["IP", "Hostname", "User", "OS", "Manufacturer", "Model", "Serial", "CPU", "Cores",
                "RAM GB", "Disk total GB", "Disk free GB", "Disk type", "GPU", "Software count",
                "MAC", "Last seen", "Warnings"])
    for m in list_machines():
        w.writerow([m["ip"], m["hostname"], m["logged_user"], m["os"], m["manufacturer"], m["model"],
                    m["serial"], m["cpu"], m["cpu_cores"], m["ram_gb"], m["disk_total_gb"],
                    m["disk_free_gb"], "/".join(m["disk_types"]), m["gpu"], m["software_count"],
                    m["mac"], m["last_seen"], "; ".join(f["text"] for f in m["flags"])])
    return PlainTextResponse("﻿" + buf.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=inventory.csv"})


@app.get("/api/settings", dependencies=[Depends(require_admin)])
def settings(request: Request) -> dict[str, Any]:
    base = str(request.base_url).rstrip("/")
    return {"version": VERSION, "server_url": base, "agent_token": CONFIG["agent_token"],
            "wmi_supported": wmi_supported()}


# ---------------------------------------------------------- network scan ---
SCAN_PORTS = {22: "SSH", 80: "HTTP", 135: "RPC", 139: "NetBIOS", 443: "HTTPS",
              445: "SMB", 3389: "RDP", 5985: "WinRM", 9100: "Printer", 161: "SNMP"}
SCAN_STATE: dict[str, Any] = {"running": False, "total": 0, "done": 0, "found": 0, "cidr": "", "started": None}


class ScanRequest(BaseModel):
    cidr: str


def guess_type(ports: list[int]) -> str:
    if 9100 in ports:
        return "เครื่องพิมพ์"
    if 3389 in ports or 445 in ports or 135 in ports:
        return "Windows"
    if 22 in ports:
        return "Linux/อุปกรณ์เครือข่าย"
    if 80 in ports or 443 in ports:
        return "อุปกรณ์ที่มีหน้าเว็บ (router/AP/กล้อง)"
    return "ไม่ทราบ"


async def _probe(ip: str, port: int, timeout: float = 0.8) -> bool:
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        w.close()
        return True
    except (OSError, asyncio.TimeoutError):
        return False
    except Exception:
        return False


async def _ping(ip: str) -> bool:
    if os.name == "nt":
        args = ["ping", "-n", "1", "-w", "700", ip]
    else:
        args = ["ping", "-c", "1", "-W", "1", ip]
    try:
        p = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.DEVNULL,
                                                 stderr=asyncio.subprocess.DEVNULL)
        return (await asyncio.wait_for(p.wait(), 3)) == 0
    except Exception:
        return False


async def _scan_host(ip: str, sem: asyncio.Semaphore) -> None:
    async with sem:
        tcp_ports = [p for p in SCAN_PORTS if p != 161]
        results = await asyncio.gather(*(_probe(ip, p) for p in tcp_ports))
        open_ports = [p for p, ok in zip(tcp_ports, results) if ok]
        alive = bool(open_ports) or await _ping(ip)
        SCAN_STATE["done"] += 1
        if not alive:
            return
        SCAN_STATE["found"] += 1
        try:
            host = (await asyncio.get_running_loop().run_in_executor(None, socket.gethostbyaddr, ip))[0]
        except Exception:
            host = ""
        with db() as c:
            c.execute("""INSERT INTO discovered(ip, hostname, ports, guess, last_seen) VALUES(?,?,?,?,?)
                         ON CONFLICT(ip) DO UPDATE SET hostname=excluded.hostname, ports=excluded.ports,
                         guess=excluded.guess, last_seen=excluded.last_seen""",
                      (ip, host, json.dumps(open_ports), guess_type(open_ports), now_iso()))


async def _run_scan(hosts: list[str]) -> None:
    sem = asyncio.Semaphore(64)
    try:
        await asyncio.gather(*(_scan_host(h, sem) for h in hosts))
    finally:
        SCAN_STATE["running"] = False


@app.post("/api/scan", dependencies=[Depends(require_admin)])
async def start_scan(req: ScanRequest) -> dict[str, Any]:
    if SCAN_STATE["running"]:
        raise HTTPException(409, "กำลังสแกนอยู่")
    try:
        net = ipaddress.ip_network(req.cidr.strip(), strict=False)
    except ValueError:
        raise HTTPException(400, "รูปแบบ IP ไม่ถูกต้อง เช่น 192.168.1.0/24")
    if net.version != 4 or net.num_addresses > 4096:
        raise HTTPException(400, "รองรับ IPv4 ไม่เกิน /20 (4096 IP) ต่อครั้ง")
    hosts = [str(h) for h in (net.hosts() if net.num_addresses > 1 else [net.network_address])]
    SCAN_STATE.update(running=True, total=len(hosts), done=0, found=0, cidr=str(net), started=now_iso())
    asyncio.create_task(_run_scan(hosts))
    return dict(SCAN_STATE)


@app.get("/api/scan", dependencies=[Depends(require_admin)])
def scan_status() -> dict[str, Any]:
    with db() as c:
        rows = c.execute("SELECT * FROM discovered").fetchall()
        managed = {}
        for m in c.execute("SELECT machine_id, hostname, ip, all_ips FROM machines"):
            for ip in [m["ip"], *json.loads(m["all_ips"] or "[]")]:
                managed[ip] = {"machine_id": m["machine_id"], "hostname": m["hostname"]}
    devices = []
    for r in rows:
        d = dict(r)
        d["ports"] = [{"port": p, "name": SCAN_PORTS.get(p, "")} for p in json.loads(r["ports"] or "[]")]
        d["agent"] = managed.get(r["ip"])
        devices.append(d)
    devices.sort(key=lambda d: _ip_key(d["ip"]))
    return {"state": SCAN_STATE, "devices": devices}


# ------------------------------------------------- agentless WMI scan ---
# Runs the Windows agent script on THIS server with -ComputerName <ip>, which reads
# hardware/software from the remote PC over WMI (DCOM, then WinRM) using admin
# credentials typed in the web page. Credentials live only in memory for the scan.
WMI_STATE: dict[str, Any] = {"running": False, "total": 0, "done": 0, "ok": 0, "results": [], "started": None}
SERVER_PORT = int(os.environ.get("NETINV_PORT", "8080"))


def agent_script() -> Path | None:
    for p in (BASE_DIR / "NetInventoryAgent.ps1",
              Path(getattr(sys, "_MEIPASS", BASE_DIR)) / "NetInventoryAgent.ps1",
              BASE_DIR.parent / "agent" / "windows" / "NetInventoryAgent.ps1"):
        if p.exists():
            return p
    return None


def wmi_supported() -> bool:
    return os.name == "nt" and agent_script() is not None


class WmiScanRequest(BaseModel):
    targets: str
    username: str
    password: str


def parse_targets(text: str) -> list[str]:
    ips: list[str] = []
    for part in text.replace(",", " ").split():
        if "-" in part and "/" not in part:  # 192.168.1.10-50
            start, end = part.split("-", 1)
            base = ipaddress.ip_address(start)
            last = ipaddress.ip_address(end) if "." in end else ipaddress.ip_address(".".join(start.split(".")[:3] + [end]))
            ips += [str(ipaddress.ip_address(i)) for i in range(int(base), int(last) + 1)]
        else:
            net = ipaddress.ip_network(part, strict=False)
            ips += [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
    return list(dict.fromkeys(ips))


async def _wmi_host(ip: str, user: str, password: str, sem: asyncio.Semaphore) -> None:
    async with sem:
        res = {"ip": ip, "status": "skip", "message": ""}
        try:
            if not (await _probe(ip, 135, 1.0) or await _probe(ip, 5985, 1.0)):
                res["message"] = "ไม่พบเครื่อง Windows (พอร์ต 135/5985 ปิด)"
                return
            env = dict(os.environ, NETINV_REMOTE_USER=user, NETINV_REMOTE_PASS=password)
            proc = await asyncio.create_subprocess_exec(
                "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(agent_script()), "-ComputerName", ip,
                "-Server", f"http://127.0.0.1:{SERVER_PORT}", "-Token", CONFIG["agent_token"],
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=env)
            try:
                out, _ = await asyncio.wait_for(proc.communicate(), 300)
            except asyncio.TimeoutError:
                proc.kill()
                res.update(status="error", message="หมดเวลา (เกิน 5 นาที)")
                return
            text = out.decode("utf-8", "replace").strip()
            if proc.returncode == 0:
                res.update(status="ok", message="ดึงข้อมูลสำเร็จ")
            else:
                msg = next((l for l in text.splitlines() if "ERROR" in l), text[-400:])
                if "Access is denied" in msg or "0x80070005" in msg:
                    msg = "สิทธิ์ไม่พอ (Access denied) – ใช้บัญชีที่เป็น admin ของเครื่องนั้น"
                elif "RPC server is unavailable" in msg or "0x800706BA" in msg:
                    msg = "firewall บล็อก WMI (RPC unavailable)"
                res.update(status="error", message=msg)
        except Exception as exc:  # noqa: BLE001
            res.update(status="error", message=str(exc))
        finally:
            WMI_STATE["done"] += 1
            if res["status"] == "ok":
                WMI_STATE["ok"] += 1
            WMI_STATE["results"].append(res)


async def _run_wmi(ips: list[str], user: str, password: str) -> None:
    sem = asyncio.Semaphore(8)
    try:
        await asyncio.gather(*(_wmi_host(ip, user, password, sem) for ip in ips))
    finally:
        WMI_STATE["running"] = False


@app.post("/api/wmi-scan", dependencies=[Depends(require_admin)])
async def start_wmi_scan(req: WmiScanRequest) -> dict[str, Any]:
    if not wmi_supported():
        raise HTTPException(400, "ต้องรัน server บน Windows (NetInventory-Server.exe) จึงจะดึงข้อมูลผ่าน WMI ได้")
    if WMI_STATE["running"]:
        raise HTTPException(409, "กำลังดึงข้อมูลอยู่")
    try:
        ips = parse_targets(req.targets)
    except ValueError:
        raise HTTPException(400, "รูปแบบ IP ไม่ถูกต้อง เช่น 192.168.1.0/24, 192.168.1.10-50 หรือ 192.168.1.5")
    if not ips or len(ips) > 1024:
        raise HTTPException(400, "ระบุได้ 1–1024 IP ต่อครั้ง")
    if not req.username or not req.password:
        raise HTTPException(400, "กรุณากรอกชื่อผู้ใช้และรหัสผ่าน")
    WMI_STATE.update(running=True, total=len(ips), done=0, ok=0, results=[], started=now_iso())
    asyncio.create_task(_run_wmi(ips, req.username, req.password))
    return {k: v for k, v in WMI_STATE.items() if k != "results"}


@app.get("/api/wmi-scan", dependencies=[Depends(require_admin)])
def wmi_scan_status() -> dict[str, Any]:
    out = dict(WMI_STATE)
    out["results"] = sorted((r for r in WMI_STATE["results"] if r["status"] != "skip"), key=lambda r: _ip_key(r["ip"]))
    out["skipped"] = sum(1 for r in WMI_STATE["results"] if r["status"] == "skip")
    out["supported"] = wmi_supported()
    return out


@app.delete("/api/scan", dependencies=[Depends(require_admin)])
def clear_scan() -> dict[str, bool]:
    with db() as c:
        c.execute("DELETE FROM discovered")
    return {"ok": True}


# ------------------------------------------------------------- frontend ---
@app.get("/", include_in_schema=False)
def index(_: str = Depends(require_admin)) -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/healthz", include_in_schema=False)
def healthz() -> JSONResponse:
    return JSONResponse({"ok": True, "version": VERSION})


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def main() -> None:
    import uvicorn
    host = os.environ.get("NETINV_HOST", "0.0.0.0")
    port = SERVER_PORT
    print("=" * 60)
    print(f" NetInventory server v{VERSION}")
    print(f" Dashboard : http://<IP ของเครื่องนี้>:{port}/")
    print(f" Login     : {CONFIG['admin_user']} / {CONFIG['admin_password']}")
    print(f" AgentToken: {CONFIG['agent_token']}")
    print(f" Config    : {CONFIG_FILE}")
    print("=" * 60)
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
