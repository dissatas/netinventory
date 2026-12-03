#!/usr/bin/env python3
"""NetInventory agent for Linux: collects hardware specs + installed packages and
sends them to the NetInventory server. Python 3.6+, standard library only.
Config: /etc/netinventory/config.json  {"server": "http://...:8080", "token": "..."}
Usage:  netinventory-agent.py [--server URL --token TOKEN] [--out report.json]
"""
import argparse, json, os, platform, re, shutil, socket, subprocess, sys, time, urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
CONFIG = "/etc/netinventory/config.json"


def run(*cmd):
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              universal_newlines=True, timeout=60).stdout
    except Exception:
        return ""


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def clean(v):
    v = (v or "").strip()
    return None if not v or re.match(r"^(To be filled.*|Default string|System Serial Number|None|0+)$", v, re.I) else v


def gb(b):
    return round(int(b) / 1024 ** 3, 1) if b else None


def os_info():
    rel = {}
    for line in read("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            rel[k] = v.strip('"')
    boot = None
    up = read("/proc/uptime").split()
    if up:
        boot = datetime.fromtimestamp(time.time() - float(up[0]), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"name": rel.get("NAME", platform.system()), "version": rel.get("VERSION_ID"),
            "build": platform.release(), "arch": platform.machine(), "install_date": None, "last_boot": boot}


def cpu_info():
    info = read("/proc/cpuinfo")
    name = next((l.split(":", 1)[1].strip() for l in info.splitlines() if l.startswith("model name")), platform.processor())
    threads = os.cpu_count()
    cores = len({l for l in info.splitlines() if l.startswith("core id")}) or threads
    sockets = len({l for l in info.splitlines() if l.startswith("physical id")}) or 1
    mhz = read("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq")
    return [{"name": name, "cores": cores * sockets, "threads": threads, "max_mhz": int(mhz) // 1000 if mhz else None}]


def memory_info():
    m = re.search(r"MemTotal:\s+(\d+)", read("/proc/meminfo"))
    total = round(int(m.group(1)) / 1024 ** 2, 1) if m else None
    modules = []
    out = run("dmidecode", "-t", "17") if shutil.which("dmidecode") else ""
    for block in out.split("Memory Device")[1:]:
        f = dict(re.findall(r"^\s+([\w ]+):\s*(.+)$", block, re.M))
        size = f.get("Size", "")
        if not re.match(r"\d", size):
            continue
        n = int(size.split()[0])
        modules.append({"slot": f.get("Locator"), "capacity_gb": n if "GB" in size else round(n / 1024, 1),
                        "speed": f.get("Speed"), "manufacturer": clean(f.get("Manufacturer")), "part": clean(f.get("Part Number"))})
    return {"total_gb": total, "modules": modules}


def disks_info():
    disks = []
    try:
        data = json.loads(run("lsblk", "-J", "-b", "-d", "-o", "NAME,MODEL,SIZE,ROTA,TRAN,SERIAL,TYPE") or "{}")
    except ValueError:
        data = {}
    for d in data.get("blockdevices", []):
        if d.get("type") != "disk" or str(d.get("name", "")).startswith(("loop", "zram", "ram")):
            continue
        health = None
        if shutil.which("smartctl"):
            o = run("smartctl", "-H", "/dev/" + d["name"])
            if "PASSED" in o or ": OK" in o:
                health = "Healthy"
            elif "FAILED" in o:
                health = "Unhealthy"
        rota = d.get("rota")
        media = "SSD" if rota in (False, "0", 0) or d.get("tran") == "nvme" else "HDD"
        disks.append({"model": clean(d.get("model")) or d["name"], "size_gb": gb(d.get("size")), "media": media,
                      "bus": (d.get("tran") or "").upper() or None, "health": health, "serial": clean(d.get("serial"))})
    return disks


def volumes_info():
    vols = []
    for line in run("df", "-P", "-B1", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay", "-T").splitlines()[1:]:
        p = line.split()
        if len(p) >= 7 and p[0].startswith("/dev/"):
            vols.append({"name": p[6], "fs": p[1], "size_gb": gb(p[2]), "free_gb": gb(p[4])})
    return vols


def gpu_info():
    return [{"name": l.split(": ", 1)[-1], "ram_mb": None, "driver": None}
            for l in run("lspci").splitlines() if re.search(r"VGA|3D controller|Display", l)]


def network_info():
    nets = []
    try:
        data = json.loads(run("ip", "-j", "addr") or "[]")
    except ValueError:
        data = []
    gw = re.search(r"default via (\S+)", run("ip", "route"))
    for n in data:
        if n.get("ifname") == "lo":
            continue
        v4 = [a["local"] for a in n.get("addr_info", []) if a.get("family") == "inet"]
        if v4:
            nets.append({"name": n.get("ifname"), "mac": (n.get("address") or "").upper(), "ipv4": v4,
                         "gateway": gw.group(1) if gw else None})
    return nets


def software_info():
    if shutil.which("dpkg-query"):
        out = run("dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Maintainer}\n")
    elif shutil.which("rpm"):
        out = run("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n")
    elif shutil.which("pacman"):
        out = "\n".join(l.replace(" ", "\t", 1) + "\t" for l in run("pacman", "-Q").splitlines())
    else:
        out = ""
    sw = []
    for line in out.splitlines():
        p = line.split("\t")
        if p and p[0]:
            sw.append({"name": p[0], "version": p[1] if len(p) > 1 else None,
                       "publisher": p[2] if len(p) > 2 else None, "install_date": None})
    return sorted(sw, key=lambda s: s["name"])


def dmi(key):
    return clean(read("/sys/class/dmi/id/" + key))


def collect():
    mid = dmi("product_uuid") or read("/etc/machine-id") or socket.gethostname()
    users = sorted({l.split()[0] for l in run("who").splitlines() if l.strip()})
    return {
        "agent_version": VERSION, "machine_id": mid, "hostname": socket.gethostname(),
        "domain": None, "logged_user": ", ".join(users) or None,
        "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os": os_info(),
        "system": {"manufacturer": dmi("sys_vendor"), "model": dmi("product_name"), "serial": dmi("product_serial"),
                   "bios_version": dmi("bios_version"), "board": clean(f"{dmi('board_vendor') or ''} {dmi('board_name') or ''}")},
        "cpu": cpu_info(), "memory": memory_info(), "disks": disks_info(), "volumes": volumes_info(),
        "gpu": gpu_info(), "network": network_info(), "monitors": [], "printers": [], "antivirus": None,
        "software": software_info(),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server"); ap.add_argument("--token"); ap.add_argument("--out")
    a = ap.parse_args()
    report = collect()
    body = json.dumps(report, ensure_ascii=False).encode("utf-8")
    if a.out:
        open(a.out, "wb").write(body)
        print("saved", a.out)
        if not a.server:
            return
    cfg = json.loads(read(CONFIG) or "{}")
    server, token = a.server or cfg.get("server"), a.token or cfg.get("token")
    if not server or not token:
        sys.exit(f"no server/token: use --server/--token or create {CONFIG}")
    req = urllib.request.Request(server.rstrip("/") + "/api/report", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "X-Agent-Token": token})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                print("sent:", r.read().decode())
                return
        except Exception as e:
            print(f"attempt {attempt + 1} failed: {e}", file=sys.stderr)
            time.sleep(15 * (attempt + 1))
    sys.exit(1)


if __name__ == "__main__":
    main()
