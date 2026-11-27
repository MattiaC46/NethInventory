#!/usr/bin/env python3
"""
NetInventory - scanner di rete con dashboard e inventario dispositivi.

Solo libreria standard Python 3.8+ (nessuna installazione richiesta).
Avvio:   python netinventory.py
Opzioni: python netinventory.py --subnet 192.168.1.0/24 --port 8765 --interval 30

Gestisce più reti separate: ognuna ha il suo inventario, la sua mappa e il suo storico.
Sezione Nmap opzionale: richiede Nmap installato (https://nmap.org o "winget install Insecure.Nmap").

Apre la dashboard su http://127.0.0.1:8765
"""
import argparse
import csv
import io
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import sqlite3
import subprocess
import tempfile
import sys
import threading
import time
import urllib.request
import uuid
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from html import unescape as html_unescape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "netinventory.db")
OUI_PATH = os.path.join(BASE_DIR, "oui.csv")
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
IS_WINDOWS = platform.system().lower() == "windows"

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    135: "RPC", 139: "NetBIOS", 443: "HTTPS", 445: "SMB", 515: "LPD",
    554: "RTSP", 631: "IPP", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
    5000: "HTTP-alt", 5900: "VNC", 8000: "HTTP-alt", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 9100: "JetDirect",
}
DEVICE_TYPES = ["Router", "Switch/AP", "PC Windows", "PC/Server Linux", "Mac/Apple",
                "Stampante", "Telecamera", "NAS", "Smartphone/Tablet", "Server", "TV/Multimedia",
                "Dispositivo IoT", "Sconosciuto"]

_db_lock = threading.Lock()
_oui = {}
scan_state = {"running": False, "current": None, "queue": [], "progress": 0, "total": 0,
              "phase": "", "found": 0, "error": None, "error_subnet": None}
_queue_lock = threading.Lock()


# ----------------------------------------------------------------- database

# ----------------------------------------------------------------- database
def db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def now():
    return datetime.now().isoformat(timespec="seconds")


def init_db():
    with _db_lock, db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS networks (
            subnet TEXT PRIMARY KEY, name TEXT, created TEXT, last_scan TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS devices (
            key TEXT PRIMARY KEY, subnet TEXT, ip TEXT, mac TEXT, hostname TEXT, vendor TEXT,
            ports TEXT DEFAULT '[]', dtype TEXT, auto_type TEXT,
            custom_name TEXT DEFAULT '', location TEXT DEFAULT '', notes TEXT DEFAULT '',
            online INTEGER DEFAULT 0, first_seen TEXT, last_seen TEXT, rtt_ms REAL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT, started TEXT, finished TEXT,
            subnet TEXT, found INTEGER)""")
        c.execute("""CREATE TABLE IF NOT EXISTS nmap_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT, started TEXT, finished TEXT, target TEXT, options TEXT,
            command TEXT, status TEXT, output TEXT, results TEXT, subnet TEXT, progress REAL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, key TEXT, kind TEXT, detail TEXT, subnet TEXT)""")

        # Migrazione dalla prima versione (dispositivi senza rete associata)
        dcols = [r[1] for r in c.execute("PRAGMA table_info(devices)")]
        for col, decl in (("subnet", "TEXT"), ("model", "TEXT DEFAULT ''"), ("serial", "TEXT DEFAULT ''"),
                          ("os", "TEXT DEFAULT ''"), ("details", "TEXT DEFAULT '{}'")):
            if col not in dcols:
                c.execute(f"ALTER TABLE devices ADD COLUMN {col} {decl}")
        ncols = [r[1] for r in c.execute("PRAGMA table_info(networks)")]
        if "snmp" not in ncols:
            c.execute("ALTER TABLE networks ADD COLUMN snmp TEXT DEFAULT 'public'")
        ecols = [r[1] for r in c.execute("PRAGMA table_info(events)")]
        if "subnet" not in ecols:
            c.execute("ALTER TABLE events ADD COLUMN subnet TEXT")
        orphans = list(c.execute("SELECT key, ip FROM devices WHERE subnet IS NULL"))
        if orphans:
            nets = [ipaddress.ip_network(r["subnet"]) for r in c.execute("SELECT subnet FROM networks")]
            nets += [ipaddress.ip_network(r["subnet"], strict=False) for r in
                     c.execute("SELECT DISTINCT subnet FROM scans WHERE subnet IS NOT NULL")]
            for row in orphans:
                addr = ipaddress.ip_address(row["ip"])
                net = next((n for n in nets if addr in n), ipaddress.ip_network(row["ip"] + "/24", strict=False))
                if net not in nets:
                    nets.append(net)
                sub = str(net)
                c.execute("INSERT OR IGNORE INTO networks (subnet, name, created) VALUES (?,?,?)",
                          (sub, sub, now()))
                newkey = f"{sub}|{row['key']}"
                c.execute("UPDATE devices SET key=?, subnet=? WHERE key=?", (newkey, sub, row["key"]))
                c.execute("UPDATE events SET key=?, subnet=? WHERE key=? AND subnet IS NULL",
                          (newkey, sub, row["key"]))


def add_network(subnet, name=""):
    try:
        net = ipaddress.ip_network(subnet.strip(), strict=False)
    except ValueError:
        raise ValueError("Indirizzo non valido. Esempio: 192.168.1.0/24")
    if net.version != 4:
        raise ValueError("Sono supportate solo reti IPv4.")
    if net.num_addresses > 4096:
        raise ValueError("Rete troppo grande: il massimo è una /20 (4096 indirizzi).")
    sub = str(net)
    with _db_lock, db() as c:
        c.execute("INSERT OR IGNORE INTO networks (subnet, name, created) VALUES (?,?,?)",
                  (sub, (name or "").strip()[:80] or sub, now()))
    return sub


def network_exists(subnet):
    with _db_lock, db() as c:
        return c.execute("SELECT 1 FROM networks WHERE subnet=?", (subnet,)).fetchone() is not None


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def default_subnet():
    return str(ipaddress.ip_network(local_ip() + "/24", strict=False))


def default_gateway():
    try:
        if IS_WINDOWS:
            out = subprocess.run(["route", "print", "0.0.0.0"], capture_output=True,
                                 text=True, timeout=5).stdout
            m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out)
        else:
            out = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=5).stdout
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
        return m.group(1) if m else None
    except Exception:
        return None


def own_mac():
    n = uuid.getnode()
    if (n >> 40) & 1:  # MAC casuale generato da Python: non è quello reale
        return ""
    return ":".join(f"{(n >> s) & 0xff:02X}" for s in range(40, -1, -8))


# ----------------------------------------------------------------- produttori (OUI)
def load_oui():
    global _oui
    if not os.path.exists(OUI_PATH):
        try:
            req = urllib.request.Request(OUI_URL, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=30) as r, open(OUI_PATH, "wb") as f:
                f.write(r.read())
        except Exception as e:
            print(f"[i] Database produttori non scaricato ({e}). Il campo produttore resterà vuoto.")
            return
    try:
        with open(OUI_PATH, encoding="utf-8", errors="ignore") as f:
            for row in csv.reader(f):
                if len(row) >= 3 and len(row[1]) == 6:
                    _oui[row[1].upper()] = row[2].strip()
        print(f"[i] Database produttori caricato: {len(_oui)} voci")
    except Exception as e:
        print(f"[i] Errore lettura oui.csv: {e}")


def vendor_for(mac):
    if not mac:
        return ""
    prefix = mac.replace(":", "").replace("-", "").upper()[:6]
    v = _oui.get(prefix, "")
    if not v and len(prefix) == 6 and int(prefix[1], 16) & 2:
        return "(MAC casuale/privato)"
    return v


# ----------------------------------------------------------------- discovery
def ping(ip):
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", "700", ip]
        flags = 0x08000000  # CREATE_NO_WINDOW
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
        flags = 0
    t = time.time()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=3, creationflags=flags)
        m = re.search(r"TTL=(\d+)", r.stdout.upper())
        ok = r.returncode == 0 and m is not None
        return ok, round((time.time() - t) * 1000, 1), int(m.group(1)) if m else None
    except Exception:
        return False, None, None


def tcp_open(ip, port, timeout=0.35):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except Exception:
        return False


def arp_table():
    table = {}
    try:
        if IS_WINDOWS:
            out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10,
                                 creationflags=0x08000000).stdout
        else:
            out = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=10).stdout
            if not out.strip():
                out = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return table
    for line in out.splitlines():
        ip = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
        mac = re.search(r"([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}", line)
        if ip and mac:
            m = mac.group(0).replace("-", ":").upper()
            m = ":".join(p.zfill(2) for p in m.split(":"))
            if m not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00") and not m.startswith("01:00:5E"):
                table[ip.group(1)] = m
    return table


def tcp_scan(ip, ports, timeout=0.6):
    """Prova tutte le porte in parallelo (connect non bloccanti): ~timeout secondi per host."""
    import selectors
    sel, socks, opened = selectors.DefaultSelector(), [], []
    try:
        for p in ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            err = s.connect_ex((ip, p))
            if err in (0,):
                opened.append(p); s.close(); continue
            socks.append(s)
            sel.register(s, selectors.EVENT_WRITE, p)
        deadline = time.time() + timeout
        while sel.get_map() and (left := deadline - time.time()) > 0:
            for key, _ in sel.select(left):
                s = key.fileobj
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                    opened.append(key.data)
                sel.unregister(s)
    except OSError:
        pass
    finally:
        for s in socks:
            s.close()
        sel.close()
    return sorted(opened)


def nbstat(ip, timeout=0.8):
    """NBSTAT (UDP 137): nome NetBIOS, gruppo di lavoro/dominio e MAC (funziona anche oltre i router)."""
    name = b"*" + b"\x00" * 15
    enc = b"".join(bytes([0x41 + (b >> 4), 0x41 + (b & 0x0F)]) for b in name)
    pkt = b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x20" + enc + b"\x00\x00\x21\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    res = {}
    try:
        s.sendto(pkt, (ip, 137))
        data, _ = s.recvfrom(2048)
        count = data[56]
        for i in range(count):
            off = 57 + i * 18
            n = data[off:off + 15].decode("ascii", "ignore").strip()
            suffix, flags = data[off + 15], int.from_bytes(data[off + 16:off + 18], "big")
            if suffix == 0x00 and n:
                res.setdefault("workgroup" if flags & 0x8000 else "netbios", n)
        mac = data[57 + count * 18: 57 + count * 18 + 6]
        if len(mac) == 6 and any(mac):
            res["nb_mac"] = ":".join(f"{b:02X}" for b in mac)
    except Exception:
        pass
    finally:
        s.close()
    return res


def dns_name(ip):
    try:
        h = socket.gethostbyaddr(ip)[0]
        return "" if h == ip else h
    except Exception:
        return ""


def _cert_fields(der):
    """Estrae CN e O del soggetto da un certificato DER (ultima occorrenza = soggetto)."""
    out = {}
    for key, oid in (("cn", b"\x06\x03\x55\x04\x03"), ("org", b"\x06\x03\x55\x04\x0a")):
        i = der.rfind(oid)
        if i >= 0:
            j = i + len(oid)
            ln = der[j + 1]
            out[key] = der[j + 2:j + 2 + ln].decode("utf-8", "ignore")
    return out


def _ssl_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # apparati vecchi
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except Exception:
        pass
    return ctx


def http_probe(ip, port, tls):
    """Titolo della pagina, header Server e certificato: spesso rivelano modello e prodotto."""
    import http.client
    res, path = {}, "/"
    try:
        for _ in range(3):  # segue fino a 2 redirect sullo stesso host
            conn = (http.client.HTTPSConnection(ip, port, timeout=2, context=_ssl_ctx()) if tls
                    else http.client.HTTPConnection(ip, port, timeout=2))
            conn.connect()
            if tls and "cert" not in res:
                try:
                    c = _cert_fields(conn.sock.getpeercert(binary_form=True) or b"")
                    if c:
                        res["cert"] = c
                except Exception:
                    pass
            conn.request("GET", path, headers={"User-Agent": "Mozilla/5.0 NetInventory"})
            r = conn.getresponse()
            if r.getheader("Server"):
                res["server"] = r.getheader("Server")[:80]
            body = r.read(65536).decode("utf-8", "ignore")
            loc = r.getheader("Location") or ""
            m = re.search(r"http-equiv=[\"']?refresh[\"']?[^>]*url=([^\"'>]+)", body, re.I)
            conn.close()
            t = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            if t and t.group(1).strip():
                res["title"] = re.sub(r"\s+", " ", html_unescape(t.group(1))).strip()[:100]
                break
            nxt = loc if r.status in (301, 302, 303, 307, 308) else (m.group(1) if m else "")
            if not nxt:
                break
            u = urlparse(nxt)
            if u.hostname and u.hostname != ip:
                break
            path = (u.path or "/") + (("?" + u.query) if u.query else "")
    except Exception:
        pass
    return res


def ssh_banner(ip):
    try:
        with socket.create_connection((ip, 22), timeout=1.5) as s:
            s.settimeout(1.5)
            return s.recv(256).decode("ascii", "ignore").strip().splitlines()[0][:100]
    except Exception:
        return ""


def rdp_name(ip):
    """Il certificato del Desktop remoto contiene il nome completo del PC Windows."""
    neg = bytes.fromhex("030000130ee000000000000100080003000000")
    try:
        with socket.create_connection((ip, 3389), timeout=1.5) as s:
            s.settimeout(1.5)
            s.sendall(neg)
            resp = s.recv(64)
            if len(resp) < 19 or resp[11] != 0x02:  # il server non accetta TLS
                return ""
            with _ssl_ctx().wrap_socket(s) as t:
                return _cert_fields(t.getpeercert(binary_form=True) or b"").get("cn", "")
    except Exception:
        return ""


def os_from_ttl(ttl):
    if not ttl:
        return ""
    return "Windows" if 64 < ttl <= 128 else "Linux/Unix/macOS" if ttl <= 64 else "Apparato di rete"


# ----------------------------------------------------------------- SNMP v2c/v1 (BER minimale)
SNMP_PORT = 161

def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, payload):
    return bytes([tag]) + _ber_len(len(payload)) + payload


def _enc_int(v):
    return _tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def _enc_oid(oid):
    parts = [int(x) for x in oid.strip(".").split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(chunk)
    return _tlv(0x06, out)


def _dec_oid(b):
    parts, v = [b[0] // 40, b[0] % 40], 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def _ber_read(data, i):
    tag, i = data[i], i + 1
    ln = data[i]; i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[i:i + n], "big"); i += n
    return tag, data[i:i + ln], i + ln


def _snmp_value(tag, v):
    if tag == 0x04:
        if v and all(32 <= c < 127 or c in (9, 10, 13) for c in v):
            return v.decode("ascii").strip()
        try:
            return v.decode("utf-8").strip() if v else ""
        except UnicodeDecodeError:
            return v.hex(":")
    if tag in (0x02, 0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(v, "big", signed=(tag == 0x02))
    if tag == 0x06:
        return _dec_oid(v)
    if tag == 0x40:
        return ".".join(map(str, v))
    return None  # noSuchObject / noSuchInstance / endOfMibView / NULL


def snmp(ip, community, oids, getnext=False, version=1, timeout=0.7, retries=1):
    """Ritorna lista [(oid, valore)] oppure None se l'host non risponde."""
    reqid = int.from_bytes(os.urandom(3), "big")
    vbs = b"".join(_tlv(0x30, _enc_oid(o) + b"\x05\x00") for o in oids)
    pdu = _tlv(0xA1 if getnext else 0xA0, _enc_int(reqid) + _enc_int(0) + _enc_int(0) + _tlv(0x30, vbs))
    msg = _tlv(0x30, _enc_int(version) + _tlv(0x04, community.encode()) + pdu)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        for _ in range(retries + 1):
            try:
                s.sendto(msg, (ip, SNMP_PORT))
                data, _ = s.recvfrom(65535)
            except socket.timeout:
                continue
            _, body, _ = _ber_read(data, 0)
            _, _, i = _ber_read(body, 0)          # version
            _, _, i = _ber_read(body, i)          # community
            _, pdu_b, _ = _ber_read(body, i)
            _, rid, j = _ber_read(pdu_b, 0)
            _, err, j = _ber_read(pdu_b, j)
            _, _, j = _ber_read(pdu_b, j)
            if int.from_bytes(rid, "big") != reqid:
                continue
            if int.from_bytes(err, "big"):
                return []
            _, vbl, _ = _ber_read(pdu_b, j)
            out, k = [], 0
            while k < len(vbl):
                _, vb, k = _ber_read(vbl, k)
                _, oidb, m = _ber_read(vb, 0)
                tag, val, _ = _ber_read(vb, m)
                out.append((_dec_oid(oidb), _snmp_value(tag, val)))
            return out
        return None
    except Exception:
        return None
    finally:
        s.close()


SNMP_SYS = {"descr": "1.3.6.1.2.1.1.1.0", "uptime": "1.3.6.1.2.1.1.3.0", "contact": "1.3.6.1.2.1.1.4.0",
            "name": "1.3.6.1.2.1.1.5.0", "location": "1.3.6.1.2.1.1.6.0"}
SNMP_EXTRA = {"hr_model": "1.3.6.1.2.1.25.3.2.1.3.1", "prt_serial": "1.3.6.1.2.1.43.5.1.1.17.1",
              "pages": "1.3.6.1.2.1.43.10.2.1.4.1.1", "ent_model": "1.3.6.1.2.1.47.1.1.1.1.13.1",
              "ent_serial": "1.3.6.1.2.1.47.1.1.1.1.11.1", "ent_fw": "1.3.6.1.2.1.47.1.1.1.1.9.1"}


def snmp_probe(ip, community):
    if not community:
        return {}
    r = snmp(ip, community, list(SNMP_SYS.values()))
    version = 1
    if not r:  # alcuni apparati vecchi parlano solo SNMP v1
        r = snmp(ip, community, list(SNMP_SYS.values()), version=0, retries=0)
        version = 0
    if not r:
        return {}
    res = {k: v for k, (_, v) in zip(SNMP_SYS, r) if v not in (None, "")}
    if version == 1:
        ex = snmp(ip, community, list(SNMP_EXTRA.values())) or []
        res.update({k: v for k, (_, v) in zip(SNMP_EXTRA, ex) if v not in (None, "")})
    if "pages" in res:  # è una stampante: legge i materiali di consumo
        supplies, oid, base = [], "1.3.6.1.2.1.43.11.1.1.6.1", "1.3.6.1.2.1.43.11.1.1.6.1."
        for _ in range(16):
            nx = snmp(ip, community, [oid], getnext=True)
            if not nx or not nx[0][0].startswith(base) or nx[0][1] is None:
                break
            oid, idx = nx[0][0], nx[0][0][len(base):]
            lv = snmp(ip, community, [f"1.3.6.1.2.1.43.11.1.1.9.1.{idx}", f"1.3.6.1.2.1.43.11.1.1.8.1.{idx}"]) or []
            level, cap = (lv[0][1], lv[1][1]) if len(lv) == 2 else (None, None)
            pct = round(level / cap * 100) if isinstance(level, int) and isinstance(cap, int) and cap > 0 and level >= 0 else None
            supplies.append({"name": str(nx[0][1])[:60], "pct": pct,
                             "state": {-3: "OK", -2: "sconosciuto"}.get(level) if pct is None else None})
        if supplies:
            res["supplies"] = supplies
    return res


# ----------------------------------------------------------------- SSDP / UPnP
def upnp_describe(url):
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            xml = r.read(200000).decode("utf-8", "ignore")
    except Exception:
        return None
    g = lambda tag: (re.search(rf"<(?:\w+:)?{tag}>(.*?)</(?:\w+:)?{tag}>", xml, re.S) or [None, ""])[1].strip()
    mn, mnum = g("modelName"), g("modelNumber")
    dt = g("deviceType").split(":")
    info = {"friendly": g("friendlyName"), "manufacturer": g("manufacturer"),
            "model": mn if mnum in mn or re.search(r"\d", mn) else f"{mn} {mnum}".strip(),
            "serial": g("serialNumber"), "devtype": dt[-2] if len(dt) >= 3 else ""}
    return {k: html_unescape(v)[:80] for k, v in info.items() if v} or None


def ssdp_discover(wait=2.5):
    """Dispositivi UPnP (TV, NAS, router, stampanti): produttore, modello, numero di serie."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    locs = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.settimeout(0.3)
        for _ in range(2):
            s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + wait
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(4096)
            except socket.timeout:
                continue
            m = re.search(rb"(?im)^location:\s*(\S+)", data)
            if m:
                locs.setdefault(ip, set()).add(m.group(1).decode("ascii", "ignore"))
    except OSError:
        pass
    finally:
        s.close()

    def fetch(item):
        ip, urls = item
        for url in sorted(urls, key=lambda u: ("rootDesc" not in u and "description" not in u.lower(), u))[:3]:
            info = upnp_describe(url)
            if info:
                return ip, info
        return ip, None

    with ThreadPoolExecutor(max_workers=16) as ex:
        return {ip: info for ip, info in ex.map(fetch, locs.items()) if info}


# ----------------------------------------------------------------- mDNS / Bonjour
MDNS_SERVICES = ["_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_airplay._tcp", "_device-info._tcp",
                 "_smb._tcp", "_googlecast._tcp", "_hap._tcp", "_companion-link._tcp", "_workstation._tcp",
                 "_ssh._tcp", "_afpovertcp._tcp", "_http._tcp", "_scanner._tcp", "_uscan._tcp"]


def _dns_name(data, i):
    labels, jumped, end = [], False, i
    for _ in range(64):
        ln = data[i]
        if ln == 0:
            i += 1
            break
        if ln & 0xC0 == 0xC0:
            if not jumped:
                end = i + 2
            i, jumped = ((ln & 0x3F) << 8) | data[i + 1], True
            continue
        labels.append(data[i + 1:i + 1 + ln].decode("utf-8", "ignore"))
        i += 1 + ln
    return ".".join(labels), (end if jumped else i)


def _mdns_parse(data, ip, found):
    info = found.setdefault(ip, {"services": set()})
    qd, an, ns, ar = (int.from_bytes(data[k:k + 2], "big") for k in (4, 6, 8, 10))
    i = 12
    for _ in range(qd):
        _, i = _dns_name(data, i)
        i += 4
    for _ in range(an + ns + ar):
        name, i = _dns_name(data, i)
        rtype = int.from_bytes(data[i:i + 2], "big")
        rdlen = int.from_bytes(data[i + 8:i + 10], "big")
        rd, rstart = data[i + 10:i + 10 + rdlen], i + 10
        i += 10 + rdlen
        if rtype == 12:  # PTR: servizio -> istanza
            target, _ = _dns_name(data, rstart)
            svc = name.replace(".local", "")
            if svc in MDNS_SERVICES:
                info["services"].add(svc.split(".")[0].lstrip("_"))
                info.setdefault("instance", target.split("._")[0])
        elif rtype == 1 and rdlen == 4 and ".".join(map(str, rd)) == ip:
            info["host"] = name
        elif rtype == 16:  # TXT
            k = 0
            while k < len(rd):
                ln = rd[k]
                kv = rd[k + 1:k + 1 + ln].decode("utf-8", "ignore")
                k += 1 + ln
                if "=" in kv:
                    key, val = kv.split("=", 1)
                    key = key.lower()
                    if key in ("ty", "product", "usb_mdl", "model", "md", "fn", "usb_mfg") and val:
                        info.setdefault(key, val.strip("()")[:80])


def mdns_discover(wait=2.5):
    """Query mDNS 'legacy unicast': ogni dispositivo risponde direttamente al nostro socket."""
    q = b"\x00\x2a\x00\x00" + len(MDNS_SERVICES).to_bytes(2, "big") + b"\x00\x00\x00\x00\x00\x00"
    for svc in MDNS_SERVICES:
        q += b"".join(bytes([len(p)]) + p.encode() for p in (svc + ".local").split(".")) + b"\x00\x00\x0c\x00\x01"
    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        s.settimeout(0.3)
        s.sendto(q, ("224.0.0.251", 5353))
        end = time.time() + wait
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(9000)
            except socket.timeout:
                continue
            try:
                _mdns_parse(data, ip, found)
            except Exception:
                continue
    except OSError:
        pass
    finally:
        s.close()
    out = {}
    for ip, info in found.items():
        model = info.get("ty") or info.get("product") or (
            f"{info.get('usb_mfg', '')} {info['usb_mdl']}".strip() if info.get("usb_mdl") else "") or info.get("md") or info.get("model", "")
        res = {"host": info.get("host", ""), "name": info.get("fn") or info.get("instance", ""),
               "model": model, "services": sorted(info["services"])}
        res = {k: v for k, v in res.items() if v}
        if res:
            out[ip] = res
    return out


def probe_host(ip, ports, community):
    """Dettagli di un singolo host, tutti senza credenziali tranne la community SNMP."""
    d = {}
    name = dns_name(ip)
    if name:
        d["dns"] = name
    d.update(nbstat(ip))
    for p, tls in ((80, False), (443, True), (8080, False), (8443, True), (5000, False), (8000, False)):
        if p in ports and "title" not in d.get("http", {}):
            h = http_probe(ip, p, tls)
            if h:
                d.setdefault("http", {}).update({k: v for k, v in h.items() if k not in d.get("http", {})})
    if 22 in ports:
        b = ssh_banner(ip)
        if b:
            d["ssh"] = b
    if 3389 in ports:
        r = rdp_name(ip)
        if r:
            d["rdp"] = r
    s = snmp_probe(ip, community)
    if s:
        d["snmp"] = s
    return d


def summarize(d, ttl, ports):
    """Da tutti i dettagli ricava: nome, modello, seriale, sistema operativo."""
    s, u, m, h = d.get("snmp", {}), d.get("upnp", {}), d.get("mdns", {}), d.get("http", {})
    name = (d.get("dns") or d.get("rdp") or d.get("netbios") or s.get("name")
            or re.sub(r"\.local$", "", m.get("host", "")) or u.get("friendly") or m.get("name") or "")
    model = ""
    if "pages" in s and s.get("hr_model"):
        model = s["hr_model"]
    um, umf = u.get("model", ""), u.get("manufacturer", "")
    if um and umf and umf.split()[0].lower() not in um.lower():
        um = f"{umf.split()[0]} {um}"
    model = model or s.get("ent_model") or m.get("model") or um
    serial = s.get("prt_serial") or s.get("ent_serial") or u.get("serial") or ""
    descr = (s.get("descr") or "").splitlines()[0][:90] if s.get("descr") else ""
    ssh = d.get("ssh", "")
    os_ = ""
    if d.get("rdp") or (d.get("workgroup") and 135 in ports):
        os_ = "Windows"
    distro = re.search(r"(Ubuntu|Debian|Raspbian|FreeBSD|CentOS|Red ?Hat|Alpine)", ssh, re.I)
    if distro:
        os_ = distro.group(1)
    elif "dropbear" in ssh.lower():
        os_ = "Linux embedded"
    if descr and not os_:
        os_ = descr
    if not os_:
        os_ = os_from_ttl(ttl)
    return {"name": name[:80], "model": str(model)[:80], "serial": str(serial)[:60], "os": os_[:90]}


def guess_type(ip, ports, vendor, gateway, hostname, det=None, model=""):
    det = det or {}
    p, v, h = set(ports), (vendor or "").lower(), (hostname or "").lower()
    sn, up, md, ht = det.get("snmp", {}), det.get("upnp", {}), det.get("mdns", {}), det.get("http", {})
    svc = set(md.get("services", []))
    txt = " ".join(str(x) for x in (sn.get("descr", ""), ht.get("title", ""), ht.get("server", ""),
                                     ht.get("cert", {}).get("org", ""), up.get("devtype", ""), up.get("model", ""),
                                     up.get("manufacturer", ""), model, " ".join(svc))).lower()
    has = lambda *words: any(w in txt for w in words)
    if ip == gateway:
        return "Router"
    if "pages" in sn or svc & {"ipp", "printer", "pdl-datastream"} or p & {9100, 515} or has(
            "printer", "laserjet", "officejet", "mfc-", "ecosys", "imagerunner", "bizhub", "workcentre"):
        return "Stampante"
    if has("diskstation", "synology", "qnap", "readynas", "truenas", "mycloud"):
        return "NAS"
    if 554 in p or has("camera", "ipcam", "hikvision", "dahua", "nvr", "dvr", "reolink"):
        return "Telecamera"
    if has("routeros", "fritz!box", "openwrt", "edgeos", "fortigate", "pfsense", "opnsense", "internetgatewaydevice", "draytek"):
        return "Router"
    if has("switch", "procurve", "catalyst", "unifi", "access point", "omada", "aruba"):
        return "Switch/AP"
    if svc & {"googlecast", "airplay"} or has("mediarenderer", "smart tv", "bravia", "webos", "tizen", "sonos"):
        return "TV/Multimedia"
    if det.get("rdp") or has("windows"):
        return "PC Windows"
    if "companion-link" in svc and "airplay" not in svc:
        return "Mac/Apple" if p & {22, 445, 5900} else "Smartphone/Tablet"
    if p & {9100, 515, 631} or any(k in v for k in ("brother", "epson", "kyocera", "lexmark", "ricoh", "canon", "xerox")):
        return "Stampante"
    if 554 in p or any(k in v for k in ("hikvision", "dahua", "axis", "reolink", "uniview")):
        return "Telecamera"
    if any(k in v for k in ("synology", "qnap", "western digital", "buffalo")):
        return "NAS"
    if any(k in v for k in ("ubiquiti", "tp-link", "cisco", "netgear", "d-link", "aruba", "mikrotik", "zyxel")):
        return "Switch/AP"
    if "apple" in v:
        return "Mac/Apple" if p & {22, 445, 5900} else "Smartphone/Tablet"
    if any(k in v for k in ("samsung", "xiaomi", "huawei", "oneplus", "oppo", "motorola")) or "android" in h or "iphone" in h:
        return "Smartphone/Tablet"
    if p & {3389, 135} or (445 in p and 22 not in p):
        return "PC Windows"
    if p & {1433, 3306}:
        return "Server"
    if 22 in p:
        return "PC/Server Linux"
    if any(k in v for k in ("espressif", "tuya", "shelly", "sonoff", "amazon", "google", "raspberry")):
        return "Dispositivo IoT"
    return "Sconosciuto"


def scan_host(ip):
    alive, rtt, ttl = ping(ip)
    ports = tcp_scan(ip, list(COMMON_PORTS)) if alive else []
    if not alive:
        # alcuni host bloccano il ping: prova poche porte frequenti
        if tcp_scan(ip, [80, 443, 445, 22, 3389, 8080], 0.4):
            alive, ports = True, tcp_scan(ip, list(COMMON_PORTS))
    return ip, alive, rtt, ttl, ports


def run_scan(subnet):
    scan_state.update(running=True, current=subnet, progress=0, total=0, phase="Ricerca dispositivi",
                      found=0)
    if scan_state["error_subnet"] == subnet:
        scan_state.update(error=None, error_subnet=None)
    started = now()
    try:
        net = ipaddress.ip_network(subnet, strict=False)
        hosts = [str(h) for h in net.hosts()]
        host_set = set(hosts)
        scan_state["total"] = len(hosts)
        my_ip = local_ip()
        is_local = ipaddress.ip_address(my_ip) in net
        gateway = default_gateway() if is_local else None
        my_mac = own_mac() if is_local else ""
        results = {}
        with ThreadPoolExecutor(max_workers=96) as ex:
            for ip, alive, rtt, ttl, ports in ex.map(scan_host, hosts):
                scan_state["progress"] += 1
                if alive:
                    results[ip] = {"rtt": rtt, "ttl": ttl, "ports": ports}
                    scan_state["found"] = len(results)

        scan_state.update(phase="Raccolta dettagli", progress=0)
        # I MAC sono visibili solo sulla rete a cui il PC è collegato direttamente
        arp = {ip: m for ip, m in arp_table().items() if ip in host_set} if is_local else {}
        for ip in arp:
            results.setdefault(ip, {"rtt": None, "ttl": None, "ports": []})
        if is_local and my_ip in host_set:
            results.setdefault(my_ip, {"rtt": 0, "ttl": None, "ports": []})
        scan_state["total"] = len(results)
        with _db_lock, db() as c:
            row = c.execute("SELECT snmp FROM networks WHERE subnet=?", (subnet,)).fetchone()
        community = row["snmp"] if row and row["snmp"] is not None else "public"

        # UPnP e Bonjour usano il multicast: funzionano solo sulla rete del PC
        disc = {}
        if is_local:
            th = [threading.Thread(target=lambda k=k, f=f: disc.__setitem__(k, f()), daemon=True)
                  for k, f in (("upnp", ssdp_discover), ("mdns", mdns_discover))]
            for t in th:
                t.start()
        details = {}
        with ThreadPoolExecutor(max_workers=32) as ex:
            futs = {ex.submit(probe_host, ip, results[ip]["ports"], community): ip for ip in results}
            for f in futs:
                try:
                    details[futs[f]] = f.result()
                except Exception:
                    details[futs[f]] = {}
                scan_state["progress"] += 1
        if is_local:
            for t in th:
                t.join(6)
        for kind in ("upnp", "mdns"):
            for ip, info in disc.get(kind, {}).items():
                if ip in details:
                    details[ip][kind] = info

        ts = now()

        def event(c, key, kind, detail):
            c.execute("INSERT INTO events (ts,key,kind,detail,subnet) VALUES (?,?,?,?,?)",
                      (ts, key, kind, detail, subnet))

        with _db_lock, db() as c:
            existing = {r["key"]: dict(r) for r in c.execute("SELECT * FROM devices WHERE subnet=?", (subnet,))}
            seen = set()
            for ip, info in results.items():
                det = details.get(ip, {})
                # MAC: tabella ARP; per le reti remote quello annunciato da NetBIOS (solo PC Windows/Samba)
                mac = my_mac if ip == my_ip and my_mac else arp.get(ip, "") or det.get("nb_mac", "")
                key = f"{subnet}|{mac or 'ip:' + ip}"
                seen.add(key)
                vendor = vendor_for(mac)
                summ = summarize(det, info["ttl"], info["ports"])
                hostname = summ["name"]
                auto = guess_type(ip, info["ports"], vendor, gateway, hostname, det, summ["model"])
                old = existing.get(key)
                if old is None:
                    ipkey = f"{subnet}|ip:{ip}"
                    old_ip = existing.get(ipkey)
                    if mac and old_ip:  # prima visto senza MAC, ora lo conosciamo: unisci
                        c.execute("UPDATE devices SET key=?, mac=? WHERE key=?", (key, mac, ipkey))
                        c.execute("UPDATE events SET key=? WHERE key=?", (key, ipkey))
                        seen.add(ipkey)
                        old = old_ip
                    else:
                        c.execute("""INSERT INTO devices (key, subnet, ip, mac, hostname, vendor, ports, dtype,
                                     auto_type, online, first_seen, last_seen, rtt_ms, model, serial, os, details)
                                     VALUES (?,?,?,?,?,?,?,?,?,1,?,?,?,?,?,?,?)""",
                                  (key, subnet, ip, mac, hostname, vendor, json.dumps(info["ports"]),
                                   auto, auto, ts, ts, info["rtt"], summ["model"], summ["serial"], summ["os"],
                                   json.dumps(det)))
                        event(c, key, "nuovo", f"{ip} {hostname or vendor}".strip())
                        continue
                if old["ip"] != ip:
                    event(c, key, "ip_cambiato", f"{old['ip']} → {ip}")
                if not old["online"]:
                    event(c, key, "tornato_online", ip)
                dtype = old["dtype"] if old["dtype"] != old["auto_type"] else auto  # rispetta modifiche manuali
                try:
                    merged = {**json.loads(old.get("details") or "{}"), **det}  # tiene quanto già noto
                except ValueError:
                    merged = det
                c.execute("""UPDATE devices SET ip=?, hostname=COALESCE(NULLIF(?, ''), hostname),
                             vendor=COALESCE(NULLIF(?, ''), vendor), ports=?, auto_type=?, dtype=?,
                             online=1, last_seen=?, rtt_ms=?, model=COALESCE(NULLIF(?, ''), model),
                             serial=COALESCE(NULLIF(?, ''), serial), os=COALESCE(NULLIF(?, ''), os),
                             details=? WHERE key=?""",
                          (ip, hostname, vendor, json.dumps(info["ports"]), auto, dtype, ts,
                           info["rtt"], summ["model"], summ["serial"], summ["os"], json.dumps(merged), key))
            for key, old in existing.items():
                if key not in seen and old["online"]:
                    c.execute("UPDATE devices SET online=0 WHERE key=?", (key,))
                    event(c, key, "offline", old["ip"])
            c.execute("INSERT INTO scans (started, finished, subnet, found) VALUES (?,?,?,?)",
                      (started, now(), subnet, len(results)))
            c.execute("UPDATE networks SET last_scan=? WHERE subnet=?", (now(), subnet))
    except Exception as e:
        scan_state.update(error=str(e), error_subnet=subnet)
        print(f"[!] Errore scansione {subnet}: {e}")


def enqueue_scans(subnets):
    """Mette in coda le reti; un solo worker le scansiona una alla volta."""
    with _queue_lock:
        for s in subnets:
            if s != scan_state["current"] and s not in scan_state["queue"]:
                scan_state["queue"].append(s)
        if scan_state["running"]:
            return
        scan_state["running"] = True
    threading.Thread(target=_scan_worker, daemon=True).start()


def _scan_worker():
    while True:
        with _queue_lock:
            if not scan_state["queue"]:
                scan_state.update(running=False, current=None, phase="", progress=0, total=0)
                return
            subnet = scan_state["queue"].pop(0)
        if network_exists(subnet):
            run_scan(subnet)


def all_subnets():
    with _db_lock, db() as c:
        return [r["subnet"] for r in c.execute("SELECT subnet FROM networks ORDER BY name COLLATE NOCASE")]



# ----------------------------------------------------------------- Nmap (installazione a cura dell'utente)
NMAP_CATEGORIES = ["default", "safe", "discovery", "version", "auth", "broadcast", "vuln"]
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_nmap_cache = {"path": None, "version": None}
nmap_job = {"id": None, "proc": None, "running": False}
_nmap_lock = threading.Lock()


def find_nmap():
    path = shutil.which("nmap")
    if not path and IS_WINDOWS:
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
            cand = os.path.join(base or "", "Nmap", "nmap.exe")
            if base and os.path.exists(cand):
                path = cand
                break
    if path and path != _nmap_cache["path"]:
        try:
            out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=10,
                                 creationflags=0x08000000 if IS_WINDOWS else 0).stdout
            m = re.search(r"Nmap version (\S+)", out)
            _nmap_cache.update(path=path, version=m.group(1) if m else "?")
        except Exception:
            return None, None
    if not path:
        _nmap_cache.update(path=None, version=None)
    return _nmap_cache["path"], _nmap_cache["version"]


def is_admin():
    try:
        if IS_WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


_TARGET_RE = re.compile(
    r"^(?:(?:\d{1,3}(?:-\d{1,3})?\.){3}\d{1,3}(?:-\d{1,3})?(?:/\d{1,2})?"   # IP, intervalli per ottetto, CIDR
    r"|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$")                  # hostname
_PORTS_RE = re.compile(r"^(?:(?:[TU]:)?\d{1,5}(?:-\d{1,5})?)(?:,(?:[TU]:)?\d{1,5}(?:-\d{1,5})?)*$")
_SCRIPT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,60}$")


def nmap_build(target, o):
    """Costruisce la riga di comando SOLO da opzioni note: niente testo libero passato a nmap."""
    tokens = [t for t in re.split(r"[\s,]+", (target or "").strip()) if t]
    if not tokens:
        raise ValueError("Indica un target: un IP, un intervallo, una subnet o un nome host.")
    if len(tokens) > 16:
        raise ValueError("Massimo 16 target per scansione.")
    for t in tokens:
        if t.startswith("-") or not _TARGET_RE.match(t):
            raise ValueError(f"Target non valido: {t}")
    args = []
    scan = o.get("scan", "sT")
    if scan not in ("sT", "sS", "sU", "sn", "sSU"):
        raise ValueError("Tipo di scansione non valido")
    args += {"sT": ["-sT"], "sS": ["-sS"], "sU": ["-sU"], "sn": ["-sn"], "sSU": ["-sS", "-sU"]}[scan]
    if scan != "sn":
        pm = o.get("ports", "default")
        if pm == "fast":
            args.append("-F")
        elif pm == "top":
            n = int(o.get("top", 100))
            if not 1 <= n <= 65535:
                raise ValueError("--top-ports deve essere tra 1 e 65535")
            args += ["--top-ports", str(n)]
        elif pm == "all":
            args.append("-p-")
        elif pm == "custom":
            p = re.sub(r"\s+", "", str(o.get("plist", "")))
            if not _PORTS_RE.match(p) or any(int(x) > 65535 for x in re.findall(r"\d+", p)):
                raise ValueError("Elenco porte non valido. Esempio: 22,80,443,8000-8100 oppure T:80,U:161")
            args += ["-p", p]
        elif pm != "default":
            raise ValueError("Modalità porte non valida")
        if o.get("sV"):
            args.append("-sV")
            iv = o.get("intensity")
            if iv not in (None, "", 7):
                iv = int(iv)
                if not 0 <= iv <= 9:
                    raise ValueError("Intensità versione tra 0 e 9")
                args += ["--version-intensity", str(iv)]
        if o.get("sC"):
            args.append("-sC")
        cats = [c for c in o.get("categories", []) if c in NMAP_CATEGORIES]
        names = [s for s in re.split(r"[\s,]+", str(o.get("scripts", "")).strip()) if s]
        for s in names:
            if not _SCRIPT_RE.match(s):
                raise ValueError(f"Nome script non valido: {s}")
        if cats or names:
            args += ["--script", ",".join(cats + names)]
    if o.get("Pn"):
        args.append("-Pn")
    if o.get("O"):
        args.append("-O")
    if o.get("traceroute"):
        args.append("--traceroute")
    t = o.get("timing", 3)
    if t not in (None, "", 3):
        t = int(t)
        if not 0 <= t <= 5:
            raise ValueError("Timing tra T0 e T5")
        args.append(f"-T{t}")
    for flag, opt in (("n", "-n"), ("open", "--open"), ("reason", "--reason")):
        if o.get(flag):
            args.append(opt)
    return args, tokens


def nmap_needs_admin(args):
    return any(a in ("-sS", "-sU", "-O", "--traceroute") for a in args)


def nmap_parse_xml(xml_text):
    import xml.etree.ElementTree as ET
    root = ET.fromstring(xml_text)
    hosts = []
    for h in root.findall("host"):
        st = h.find("status")
        item = {"state": st.get("state") if st is not None else "", "ports": [], "scripts": []}
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                item["ip"] = a.get("addr")
            elif a.get("addrtype") == "mac":
                item["mac"] = a.get("addr", "").upper()
                item["mac_vendor"] = a.get("vendor", "")
        item["hostnames"] = [n.get("name") for n in h.findall("hostnames/hostname") if n.get("name")]
        for p in h.findall("ports/port"):
            ps, sv = p.find("state"), p.find("service")
            port = {"port": int(p.get("portid")), "proto": p.get("protocol"),
                    "state": ps.get("state") if ps is not None else "",
                    "reason": ps.get("reason", "") if ps is not None else "",
                    "service": sv.get("name", "") if sv is not None else "",
                    "version": " ".join(x for x in ((sv.get("product", ""), sv.get("version", ""),
                                                     f"({sv.get('extrainfo')})" if sv.get("extrainfo") else "")
                                                    if sv is not None else ()) if x),
                    "scripts": [{"id": s.get("id"), "output": (s.get("output") or "").strip()[:4000]}
                                for s in p.findall("script")]}
            item["ports"].append(port)
        for s in h.findall("hostscript/script"):
            item["scripts"].append({"id": s.get("id"), "output": (s.get("output") or "").strip()[:4000]})
        om = h.find("os/osmatch")
        if om is not None:
            item["os"] = om.get("name")
            item["os_accuracy"] = int(om.get("accuracy", 0))
        up = h.find("uptime")
        if up is not None and up.get("seconds"):
            item["uptime_s"] = int(up.get("seconds"))
        hops = h.findall("trace/hop")
        if hops:
            item["trace"] = [{"ttl": x.get("ttl"), "ip": x.get("ipaddr"), "rtt": x.get("rtt"), "host": x.get("host", "")}
                             for x in hops]
        hosts.append(item)
    fin = root.find("runstats/finished")
    hs = root.find("runstats/hosts")
    summary = {"elapsed": fin.get("elapsed") if fin is not None else None,
               "summary": fin.get("summary") if fin is not None else "",
               "up": int(hs.get("up", 0)) if hs is not None else len(hosts),
               "total": int(hs.get("total", 0)) if hs is not None else len(hosts)}
    return {"hosts": [x for x in hosts if x["state"] == "up" or x["ports"]], "stats": summary}


def _nmap_runner(job_id, cmd, xml_path):
    output, last_save = [], time.time()

    def save(final=False, status=None, results=None):
        with _db_lock, db() as c:
            if final:
                c.execute("UPDATE nmap_scans SET output=?, status=?, finished=?, results=? WHERE id=?",
                          ("".join(output)[-400000:], status, now(), json.dumps(results) if results else None, job_id))
            else:
                c.execute("UPDATE nmap_scans SET output=?, progress=? WHERE id=?",
                          ("".join(output)[-400000:], nmap_job.get("progress", 0), job_id))

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                encoding="utf-8", errors="replace", bufsize=1,
                                creationflags=0x08000000 if IS_WINDOWS else 0)
        nmap_job["proc"] = proc
        for line in proc.stdout:
            output.append(line)
            m = re.search(r"About ([\d.]+)% done", line)
            if m:
                nmap_job["progress"] = float(m.group(1))
            if time.time() - last_save > 2:
                save()
                last_save = time.time()
        proc.wait()
        status = "annullata" if nmap_job.get("cancelled") else ("completata" if proc.returncode == 0 else "errore")
        results = None
        try:
            with open(xml_path, encoding="utf-8", errors="replace") as f:
                xml = f.read()
            if xml.strip():
                results = nmap_parse_xml(xml)
        except Exception as e:
            if status == "completata":
                output.append(f"\n[NetInventory] Impossibile leggere il risultato XML: {e}\n")
        save(final=True, status=status, results=results)
    except Exception as e:
        output.append(f"\n[NetInventory] Errore: {e}\n")
        save(final=True, status="errore")
    finally:
        try:
            os.remove(xml_path)
        except OSError:
            pass
        nmap_job.update(running=False, proc=None)


def nmap_start(target, opts, subnet):
    path, _ = find_nmap()
    if not path:
        raise ValueError("Nmap non trovato. Installalo da nmap.org e premi «Verifica di nuovo».")
    args, tokens = nmap_build(target, opts)
    with _nmap_lock:
        if nmap_job["running"]:
            raise RuntimeError("C'è già una scansione Nmap in corso.")
        fd, xml_path = tempfile.mkstemp(prefix="netinv-nmap-", suffix=".xml")
        os.close(fd)
        cmd = [path] + args + ["--stats-every", "5s", "-oX", xml_path] + tokens
        shown = "nmap " + " ".join(args + tokens)
        with _db_lock, db() as c:
            cur = c.execute("""INSERT INTO nmap_scans (started, target, options, command, status, output, subnet, progress)
                               VALUES (?,?,?,?,?,?,?,0)""",
                            (now(), " ".join(tokens), json.dumps(opts), shown, "in corso", "", subnet))
            job_id = cur.lastrowid
        nmap_job.update(id=job_id, running=True, progress=0, cancelled=False)
    threading.Thread(target=_nmap_runner, args=(job_id, cmd, xml_path), daemon=True).start()
    return job_id, shown


def nmap_import(job_id):
    """Copia porte, versioni e sistema operativo rilevati da Nmap nei dispositivi dell'inventario."""
    with _db_lock, db() as c:
        row = c.execute("SELECT * FROM nmap_scans WHERE id=?", (job_id,)).fetchone()
        if not row or not row["results"]:
            raise ValueError("Questa scansione non ha risultati da importare.")
        res = json.loads(row["results"])
        nets = [(ipaddress.ip_network(r["subnet"]), r["subnet"]) for r in c.execute("SELECT subnet FROM networks")]
        updated = created = skipped = 0
        ts = now()
        generic_os = {"", "Windows", "Linux/Unix/macOS", "Apparato di rete"}
        for h in res["hosts"]:
            ip = h.get("ip")
            if not ip:
                continue
            sub = next((s for n, s in nets if ipaddress.ip_address(ip) in n), None)
            if not sub:
                skipped += 1
                continue
            info = {"when": row["finished"] or ts, "command": row["command"],
                    "ports": [{k: p[k] for k in ("port", "proto", "state", "service", "version")}
                              for p in h["ports"] if p["state"].startswith("open")]}
            if h.get("os"):
                info["os"] = f"{h['os']} ({h.get('os_accuracy', 0)}%)"
            mac = h.get("mac", "")
            dev = c.execute("SELECT * FROM devices WHERE subnet=? AND ip=? ORDER BY online DESC, last_seen DESC",
                            (sub, ip)).fetchone()
            if dev is None and mac:
                dev = c.execute("SELECT * FROM devices WHERE key=?", (f"{sub}|{mac}",)).fetchone()
            if dev:
                try:
                    det = json.loads(dev["details"] or "{}")
                except ValueError:
                    det = {}
                det["nmap"] = info
                new_os = dev["os"] or ""
                if h.get("os") and h.get("os_accuracy", 0) >= 90 and new_os in generic_os:
                    new_os = h["os"]
                hostname = dev["hostname"] or (h["hostnames"][0] if h["hostnames"] else "")
                c.execute("UPDATE devices SET details=?, os=?, hostname=? WHERE key=?",
                          (json.dumps(det), new_os, hostname, dev["key"]))
                updated += 1
            else:
                key = f"{sub}|{mac or 'ip:' + ip}"
                tcp = [p["port"] for p in h["ports"] if p["proto"] == "tcp" and p["state"] == "open"]
                os_ = h["os"] if h.get("os") and h.get("os_accuracy", 0) >= 90 else ""
                vendor = h.get("mac_vendor") or vendor_for(mac)
                c.execute("""INSERT OR IGNORE INTO devices (key, subnet, ip, mac, hostname, vendor, ports, dtype,
                             auto_type, online, first_seen, last_seen, model, serial, os, details)
                             VALUES (?,?,?,?,?,?,?,?,?,1,?,?,'','',?,?)""",
                          (key, sub, ip, mac, h["hostnames"][0] if h["hostnames"] else "", vendor,
                           json.dumps(sorted(set(tcp))[:50]), "Sconosciuto", "Sconosciuto", ts, ts, os_,
                           json.dumps({"nmap": info})))
                c.execute("INSERT INTO events (ts,key,kind,detail,subnet) VALUES (?,?,?,?,?)",
                          (ts, key, "nuovo", f"{ip} (da Nmap)", sub))
                created += 1
    return {"updated": updated, "created": created, "skipped": skipped}


# ----------------------------------------------------------------- web
DASHBOARD_HTML = r'''<!doctype html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Inventario rete</title>
<style>
:root{
  --bg:#EEF1F4; --surface:#FFFFFF; --ink:#18212B; --muted:#5B6875; --line:#D5DCE3;
  --accent:#1F5FA8; --accent-ink:#FFFFFF; --on:#1E8E5A; --off:#B7C0C9; --new:#C77D0A;
  --cell:#E2E7EC; --row-hover:#F5F8FB; --danger:#B3362B;
  color-scheme: light;
}
@media (prefers-color-scheme: dark){
  :root{
    --bg:#12171D; --surface:#1A2129; --ink:#E4E9EE; --muted:#93A0AD; --line:#2C3640;
    --accent:#5B9BE0; --accent-ink:#0E1620; --on:#3DBE80; --off:#4A5561; --new:#E2A23A;
    --cell:#232C35; --row-hover:#212A33; --danger:#E0695E;
    color-scheme: dark;
  }
}
*{box-sizing:border-box}
html,body{margin:0}
body{background:var(--bg);color:var(--ink);
  font:15px/1.45 "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Roboto,sans-serif;
  font-variant-numeric:tabular-nums}
button,input,select,textarea{font:inherit;color:inherit}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}

header{display:flex;flex-wrap:wrap;gap:16px;align-items:center;justify-content:space-between;
  padding:20px 28px;border-bottom:1px solid var(--line);background:var(--surface)}
h1{font-size:22px;font-weight:650;margin:0;letter-spacing:-.01em}
.sub{color:var(--muted);font-size:13px}
.btn{text-decoration:none;color:var(--ink);padding:8px 14px;border-radius:6px;border:1px solid var(--line);background:var(--surface);cursor:pointer}
.btn.primary{background:var(--accent);color:var(--accent-ink);border-color:var(--accent);font-weight:600}
.btn:disabled{opacity:.55;cursor:default}
.btn.danger{color:var(--danger)}
.progress{height:3px;background:var(--line);position:relative;overflow:hidden}
.progress i{position:absolute;inset:0 auto 0 0;background:var(--accent);width:0;transition:width .3s}

main{padding:24px 28px;display:grid;grid-template-columns:230px minmax(0,1fr) 280px;gap:24px;max-width:1800px;margin:0 auto;align-items:start}
@media (max-width:1250px){main{grid-template-columns:minmax(0,1fr) 280px}.nets{grid-column:1 / -1}.netactions{flex-direction:row;flex-wrap:wrap}}
main>section{min-width:0}
@media (max-width:1000px){main{grid-template-columns:minmax(0,1fr);padding:16px}}

/* elenco reti */
.nets{display:flex;flex-direction:column;gap:14px;position:sticky;top:16px}
@media (max-width:1250px){.nets{position:static}}
.nets h2{font-size:15px;margin:0;font-weight:600}
.netlist{display:flex;flex-direction:column;gap:6px;list-style:none;margin:0;padding:0}
@media (max-width:1250px){.netlist{flex-direction:row;overflow-x:auto;padding-bottom:4px}.netlist li{flex:0 0 220px}}
.net{display:block;width:100%;text-align:left;background:var(--surface);border:1px solid var(--line);border-radius:8px;
  padding:10px 12px;cursor:pointer;position:relative;overflow:hidden}
.net:hover{border-color:var(--muted)}
.net[aria-current=true]{border-color:var(--accent);box-shadow:inset 3px 0 0 var(--accent)}
.net .n-name{font-weight:600;display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.net .n-sub{font-size:12px;color:var(--muted)}
.net .n-stats{font-size:13px;margin-top:4px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.net .n-on{color:var(--on);font-weight:600}
.net .n-new{color:var(--new);font-size:12px;font-weight:600}
.net .n-state{font-size:12px;color:var(--muted)}
.net .n-bar{position:absolute;left:0;bottom:0;height:3px;background:var(--accent);transition:width .3s}
.addnet{background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:12px}
.addnet summary{cursor:pointer;font-weight:600;font-size:14px}
.addnet label{margin-top:8px}
.addnet input[type=text]{width:100%;padding:7px 9px;border:1px solid var(--line);border-radius:6px;background:var(--bg)}
.addnet .check{display:flex;gap:6px;align-items:center;color:var(--ink);font-size:13px;margin-top:10px}
.addnet .btn{width:100%;margin-top:10px}
.addnet .formerr{color:var(--danger);font-size:13px;margin:6px 0 0}
.netactions{display:flex;flex-direction:column;gap:6px}
.netactions .btn{text-align:center}

/* intestazione della rete selezionata */
.nethead{display:flex;justify-content:space-between;align-items:flex-end;gap:12px;flex-wrap:wrap;margin-bottom:16px}
.nethead h2{font-size:24px;margin:0;font-weight:650;letter-spacing:-.01em;display:flex;gap:10px;align-items:center}
.nethead h2 input{font:inherit;padding:2px 6px;border:1px solid var(--accent);border-radius:6px;background:var(--surface);width:min(420px,70vw)}
.linkbtn{background:none;border:0;padding:2px 4px;color:var(--accent);cursor:pointer;font-size:13px;font-weight:400}
.nethead .acts{display:flex;gap:8px;flex-wrap:wrap}
.remote{font-size:13px;color:var(--muted);margin-top:4px}

/* mappa della sottorete: l'elemento caratteristico */
.map{background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:16px 18px 14px}
.map-head{display:flex;justify-content:space-between;align-items:baseline;gap:12px;margin-bottom:12px;flex-wrap:wrap}
.map-head h2{font-size:15px;margin:0;font-weight:600}
.legend{display:flex;gap:14px;font-size:12px;color:var(--muted)}
.legend span::before{content:"";display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px;background:var(--c)}
.grid{display:grid;grid-template-columns:repeat(32,minmax(0,1fr));gap:3px}
@media (max-width:700px){.grid{grid-template-columns:repeat(16,minmax(0,1fr))}}
.cell{aspect-ratio:1;border-radius:3px;background:var(--cell);border:0;padding:0;cursor:default;
  font-size:9px;color:transparent;position:relative}
.cell.on{background:var(--on);cursor:pointer}
.cell.offd{background:var(--off);cursor:pointer}
.cell.nw{box-shadow:inset 0 0 0 2px var(--new)}
.cell.gw{background:var(--accent);cursor:pointer}
.cell.sel{outline:2px solid var(--ink);outline-offset:1px}
.cell:hover{color:var(--surface)}
.cell.on:hover,.cell.offd:hover,.cell.gw:hover{color:#fff}
.tip{position:fixed;pointer-events:none;background:var(--ink);color:var(--bg);font-size:12px;padding:6px 9px;border-radius:5px;z-index:20;display:none;max-width:260px}

.filters{display:flex;gap:6px;margin:20px 0 12px;flex-wrap:wrap;align-items:center}
.chip{border:1px solid var(--line);background:var(--surface);border-radius:999px;padding:5px 12px;cursor:pointer;font-size:14px}
.chip b{font-weight:650;margin-left:4px}
.chip[aria-pressed=true]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
.filters .search{margin-left:auto;padding:7px 10px;border:1px solid var(--line);border-radius:6px;background:var(--surface);min-width:240px}

.tablewrap{background:var(--surface);border:1px solid var(--line);border-radius:8px;overflow-x:auto}
table{border-collapse:collapse;width:100%;min-width:900px;font-size:14px}
th{text-align:left;font-weight:600;color:var(--muted);font-size:13px;padding:10px 12px;border-bottom:1px solid var(--line);cursor:pointer;user-select:none;white-space:nowrap}
th[aria-sort]::after{content:" ↓";color:var(--ink)}
th[aria-sort=ascending]::after{content:" ↑"}
td{padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}
tbody tr{cursor:pointer}
tbody tr:hover{background:var(--row-hover)}
tbody tr.sel{background:var(--row-hover);box-shadow:inset 3px 0 0 var(--accent)}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--off)}
.dot.on{background:var(--on)}
.name{font-weight:600}
.small{font-size:12px;color:var(--muted)}
.badge-new{font-size:11px;color:var(--new);border:1px solid var(--new);border-radius:4px;padding:0 5px;margin-left:6px;font-weight:600}
.ports{display:flex;flex-wrap:wrap;gap:4px}
.port{font-size:12px;padding:1px 6px;border-radius:4px;background:var(--bg);border:1px solid var(--line);white-space:nowrap}
a.port{color:var(--accent);text-decoration:none}
a.port:hover{border-color:var(--accent)}
.empty{padding:48px 24px;text-align:center;color:var(--muted)}

aside{display:flex;flex-direction:column;gap:20px}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:16px 18px}
.panel h2{font-size:15px;margin:0 0 12px;font-weight:600}
label{display:block;font-size:13px;color:var(--muted);margin:10px 0 4px}
.panel input,.panel select,.panel textarea{width:100%;padding:7px 9px;border:1px solid var(--line);border-radius:6px;background:var(--bg)}
.panel textarea{min-height:70px;resize:vertical}
dl{display:grid;grid-template-columns:minmax(80px,max-content) minmax(0,1fr);gap:4px 12px;margin:0;font-size:13px}
dt{color:var(--muted)} dd{margin:0;overflow-wrap:anywhere}
.actions{display:flex;gap:8px;margin-top:14px;justify-content:space-between}
.events{list-style:none;padding:0;margin:0;font-size:13px;max-height:420px;overflow:auto}
.events li{padding:7px 0;border-bottom:1px solid var(--line)}
.events li:last-child{border:0}
.ev-kind{font-weight:600}
.ev-nuovo{color:var(--new)} .ev-offline{color:var(--muted)} .ev-tornato_online{color:var(--on)} .ev-ip_cambiato{color:var(--accent)}
.sect{font-size:13px;font-weight:600;margin:16px 0 6px;padding-top:12px;border-top:1px solid var(--line)}
.supply{font-size:12px;margin:6px 0}
.supply .track{height:6px;border-radius:3px;background:var(--cell);margin-top:3px;overflow:hidden}
.supply .fill{height:100%;background:var(--on)}
.supply .fill.low{background:var(--new)}
.supply .fill.empty{background:var(--danger)}
.snmpline{font-size:13px;color:var(--muted);margin-top:2px}
.snmpline input{font:inherit;padding:1px 6px;border:1px solid var(--accent);border-radius:5px;background:var(--surface);width:160px}
.tool-nav{display:flex;flex-direction:column;gap:6px}
.nmapview{grid-column:2 / -1;min-width:0}
@media (max-width:1250px){.nmapview{grid-column:1 / -1}}
.nm-grid{display:grid;grid-template-columns:minmax(320px,400px) minmax(0,1fr);gap:20px;align-items:start}
@media (max-width:1000px){.nm-grid{grid-template-columns:minmax(0,1fr)}}
.nm-form fieldset{border:0;border-top:1px solid var(--line);margin:14px 0 0;padding:12px 0 0}
.nm-form legend{font-size:13px;font-weight:600;padding:0 6px 0 0}
.nm-form .opt{display:flex;gap:8px;align-items:flex-start;font-size:14px;color:var(--ink);margin:6px 0}
.nm-form .opt input[type=radio],.nm-form .opt input[type=checkbox]{width:auto;margin-top:3px}
.nm-form .opt .flag{color:var(--muted);font-size:12px}
.nm-form .opt input[type=text],.nm-form .opt input[type=number]{width:120px;padding:3px 7px}
.nm-form .opt.off{opacity:.45}
.nm-form .row2{display:flex;gap:8px}
.nm-form .row2 > *{flex:1}
.cats{display:flex;flex-wrap:wrap;gap:4px 12px}
.presets{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.presets .chip{font-size:13px}
.cmd{display:block;margin-top:14px;padding:10px 12px;border-radius:6px;background:var(--bg);border:1px solid var(--line);
  font:13px/1.45 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.cmd.bad{color:var(--danger)}
.warn{font-size:13px;color:var(--new);margin:8px 0 0}
.nm-actions{display:flex;gap:8px;margin-top:12px}
.nm-actions .btn{flex:1}
.nm-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.tabs{display:flex;gap:4px}
pre.log{margin:12px 0 0;max-height:460px;overflow:auto;background:var(--bg);border:1px solid var(--line);border-radius:6px;
  padding:10px 12px;font:12px/1.5 ui-monospace,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.host{border:1px solid var(--line);border-radius:8px;margin-top:12px;overflow:hidden}
.host-h{padding:10px 14px;background:var(--bg);display:flex;flex-wrap:wrap;gap:4px 14px;align-items:baseline}
.host-h b{font-size:15px}
.host table{min-width:0;font-size:13px}
.host td,.host th{padding:6px 14px;cursor:default}
.host tbody tr{cursor:default}
.host tbody tr:hover{background:none}
.st-open{color:var(--on);font-weight:600}
.st-filtered{color:var(--new)}
.st-closed{color:var(--muted)}
details.script{margin:4px 0;font-size:12px}
details.script summary{cursor:pointer;color:var(--accent)}
details.script pre{margin:4px 0 0;white-space:pre-wrap;font:12px/1.45 ui-monospace,Consolas,monospace;background:var(--bg);padding:8px;border-radius:5px;overflow-wrap:anywhere}
.hist{list-style:none;margin:0;padding:0;font-size:13px}
.hist li{display:flex;gap:6px;align-items:flex-start;border-bottom:1px solid var(--line)}
.hist li:last-child{border:0}
.hist button.h-open{flex:1;text-align:left;background:none;border:0;padding:8px 2px;cursor:pointer}
.hist button.h-open[aria-current=true] .h-t{color:var(--accent)}
.hist .h-t{font-weight:600}
.hist button.h-del{background:none;border:0;color:var(--muted);cursor:pointer;padding:8px 4px}
.notice{padding:14px 16px;border:1px solid var(--line);border-radius:8px;background:var(--surface)}
.notice code{font:13px ui-monospace,Consolas,monospace;background:var(--bg);padding:2px 6px;border-radius:4px}
.toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:var(--ink);color:var(--bg);padding:9px 16px;border-radius:6px;font-size:14px;display:none;z-index:30}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
</style>
</head>
<body>
<header>
  <div>
    <h1>Inventario rete</h1>
    <div class="sub" id="meta">Caricamento…</div>
  </div>

</header>
<div class="progress" aria-hidden="true"><i id="bar"></i></div>

<main>
  <nav class="nets" aria-label="Reti">
    <h2>Reti</h2>
    <ul class="netlist" id="netlist"></ul>
    <div class="netactions">
      <button class="btn" id="scanAllBtn">Scansiona tutte le reti</button>
      <a class="btn" href="/api/export.csv" download>Esporta tutte in CSV</a>
    </div>
    <details class="addnet" id="addnet">
      <summary>Aggiungi rete</summary>
      <label for="nSub">Subnet</label><input type="text" id="nSub" placeholder="192.168.10.0/24" autocomplete="off">
      <label for="nName">Nome</label><input type="text" id="nName" placeholder="es. Cliente Rossi, sede Torino" autocomplete="off">
      <label class="check"><input type="checkbox" id="nScan" checked> Scansiona subito</label>
      <p class="formerr" id="nErr" hidden></p>
      <button class="btn primary" id="addBtn">Aggiungi rete</button>
    </details>
    <h2>Strumenti</h2>
    <div class="tool-nav">
      <button class="net" id="nmapNav" aria-current="false">
        <span class="n-name">Scansione Nmap</span>
        <span class="n-state" id="nmapNavState">Porte, servizi e sistemi operativi</span>
        <span class="n-bar" id="nmapNavBar" style="width:0"></span>
      </button>
    </div>
  </nav>

  <section id="invView">
    <div class="nethead">
      <div>
        <h2 id="netTitle">…</h2>
        <div class="remote" id="netNote"></div>
        <div class="snmpline" id="snmpLine"></div>
      </div>
      <div class="acts">
        <button class="btn primary" id="scanBtn">Scansiona questa rete</button>
        <a class="btn" id="exportBtn" href="#" download>Esporta CSV</a>
        <button class="btn danger" id="delNetBtn">Elimina rete</button>
      </div>
    </div>
    <div class="map">
      <div class="map-head">
        <h2 id="mapTitle">Mappa indirizzi</h2>
        <div class="legend">
          <span style="--c:var(--on)">Online</span>
          <span style="--c:var(--off)">Offline</span>
          <span style="--c:var(--accent)">Gateway</span>
          <span style="--c:var(--cell)">Libero</span>
        </div>
      </div>
      <div class="grid" id="grid"></div>
    </div>

    <div class="filters" role="group" aria-label="Filtri">
      <button class="chip" data-f="all" aria-pressed="true">Tutti<b id="cAll">0</b></button>
      <button class="chip" data-f="on" aria-pressed="false">Online<b id="cOn">0</b></button>
      <button class="chip" data-f="off" aria-pressed="false">Offline<b id="cOff">0</b></button>
      <button class="chip" data-f="new" aria-pressed="false">Nuovi (24 ore)<b id="cNew">0</b></button>
      <select class="chip" id="typeFilter" aria-label="Filtra per tipo"><option value="">Ogni tipo</option></select>
      <input class="search" id="q" type="search" placeholder="Cerca IP, nome, MAC, produttore, note…">
    </div>

    <div class="tablewrap">
      <table>
        <thead><tr>
          <th data-k="online" style="width:30px" aria-label="Stato"></th>
          <th data-k="ip" aria-sort="ascending">IP</th>
          <th data-k="label">Nome</th>
          <th data-k="mac">MAC</th>
          <th data-k="vendor">Produttore e modello</th>
          <th data-k="dtype">Tipo</th>
          <th>Servizi</th>
          <th data-k="last_seen">Ultimo visto</th>
        </tr></thead>
        <tbody id="rows"></tbody>
      </table>
      <div class="empty" id="empty" hidden>Nessun dispositivo in questa rete. Avvia una scansione per popolare l’inventario.</div>
    </div>
  </section>

  <aside id="invAside">
    <div class="panel" id="detail">
      <h2>Dettagli dispositivo</h2>
      <p class="small" id="detailEmpty">Seleziona un dispositivo dalla mappa o dalla tabella per dargli un nome, un tipo e una posizione.</p>
      <div id="detailForm" hidden>
        <div id="detailInfo"></div>
        <div class="sect">Dati inventario</div><label for="fName" style="margin-top:0">Nome</label><input id="fName" placeholder="es. PC Contabilità">
        <label for="fType">Tipo</label><select id="fType"></select>
        <label for="fLoc">Posizione</label><input id="fLoc" placeholder="es. Ufficio 2, armadio rack">
        <label for="fNotes">Note</label><textarea id="fNotes" placeholder="Utente, numero di serie, garanzia…"></textarea>
        <button class="btn" id="nmDevBtn" style="width:100%;margin-top:14px">Analizza con Nmap</button>
        <div class="actions">
          <button class="btn danger" id="delBtn">Rimuovi</button>
          <button class="btn primary" id="saveBtn">Salva</button>
        </div>
      </div>
    </div>
    <div class="panel">
      <h2>Ultime variazioni</h2>
      <ul class="events" id="events"><li class="small">Nessuna variazione registrata.</li></ul>
    </div>
  </aside>

  <section class="nmapview" id="nmapView" hidden>
    <div class="nethead">
      <div>
        <h2>Scansione Nmap</h2>
        <div class="remote" id="nmInfo">Verifica di Nmap…</div>
      </div>
    </div>
    <div class="notice" id="nmMissing" hidden>
      <p style="margin-top:0"><b>Nmap non è installato su questo PC.</b> Scaricalo da nmap.org oppure, su Windows, apri il Prompt dei comandi e lancia <code>winget install Insecure.Nmap</code>. Durante l’installazione accetta anche Npcap.</p>
      <button class="btn" id="nmRecheck">Verifica di nuovo</button>
    </div>
    <div class="notice" id="nmBlocked" hidden></div>

    <div class="nm-grid" id="nmMain" hidden>
      <div>
        <div class="panel nm-form">
          <label for="nmTarget" style="margin-top:0">Target</label>
          <input id="nmTarget" placeholder="192.168.1.10, 192.168.1.0/24, 10.0.0.1-50, server.local" autocomplete="off" spellcheck="false">
          <div class="row2" style="margin-top:6px">
            <select id="nmNetPick" aria-label="Inserisci una rete come target"><option value="">Inserisci una rete…</option></select>
          </div>
          <div class="presets" role="group" aria-label="Preset">
            <button class="chip" data-preset="quick">Veloce</button>
            <button class="chip" data-preset="services">Servizi e versioni</button>
            <button class="chip" data-preset="full">Completo</button>
            <button class="chip" data-preset="udp">UDP comuni</button>
            <button class="chip" data-preset="ping">Solo host attivi</button>
          </div>

          <fieldset><legend>Tipo di scansione</legend>
            <label class="opt"><input type="radio" name="scan" value="sT" checked><span>Connessione TCP completa <span class="flag">-sT, non richiede privilegi</span></span></label>
            <label class="opt"><input type="radio" name="scan" value="sS"><span>SYN, più veloce e discreta <span class="flag">-sS</span></span></label>
            <label class="opt"><input type="radio" name="scan" value="sU"><span>UDP <span class="flag">-sU, lenta</span></span></label>
            <label class="opt"><input type="radio" name="scan" value="sSU"><span>SYN e UDP insieme <span class="flag">-sS -sU</span></span></label>
            <label class="opt"><input type="radio" name="scan" value="sn"><span>Solo host attivi, senza porte <span class="flag">-sn</span></span></label>
          </fieldset>

          <fieldset id="fsPorts"><legend>Porte</legend>
            <label class="opt"><input type="radio" name="ports" value="default" checked><span>Le 1000 più comuni <span class="flag">predefinito</span></span></label>
            <label class="opt"><input type="radio" name="ports" value="fast"><span>Le 100 più comuni <span class="flag">-F</span></span></label>
            <label class="opt"><input type="radio" name="ports" value="top"><span>Le più comuni: <input type="number" id="nmTop" min="1" max="65535" value="200" aria-label="Numero di porte"> <span class="flag">--top-ports</span></span></label>
            <label class="opt"><input type="radio" name="ports" value="all"><span>Tutte, da 1 a 65535 <span class="flag">-p-</span></span></label>
            <label class="opt"><input type="radio" name="ports" value="custom"><span>Elenco: <input type="text" id="nmPlist" placeholder="22,80,443,8000-8100" aria-label="Elenco porte" spellcheck="false"> <span class="flag">-p</span></span></label>
          </fieldset>

          <fieldset><legend>Rilevamento</legend>
            <label class="opt"><input type="checkbox" id="oPn"><span>Salta il ping, considera tutti gli host attivi <span class="flag">-Pn</span></span></label>
            <label class="opt need-ports"><input type="checkbox" id="osV"><span>Versione dei servizi <span class="flag">-sV</span>, intensità
              <select id="nmIntensity" aria-label="Intensità rilevamento versione" style="width:auto;padding:1px 4px">
                <option value="0">0 leggera</option><option value="2">2</option><option value="5">5</option><option value="7" selected>7 normale</option><option value="9">9 tutte le prove</option>
              </select></span></label>
            <label class="opt"><input type="checkbox" id="oO"><span>Sistema operativo <span class="flag">-O</span></span></label>
            <label class="opt need-ports"><input type="checkbox" id="osC"><span>Script predefiniti <span class="flag">-sC</span></span></label>
            <label class="opt"><input type="checkbox" id="oTrace"><span>Percorso di rete <span class="flag">--traceroute</span></span></label>
          </fieldset>

          <fieldset id="fsScripts"><legend>Script NSE <span class="flag" style="font-weight:400">--script</span></legend>
            <div class="cats" id="nmCats"></div>
            <label class="opt"><span>Altri script per nome: <input type="text" id="nmScripts" placeholder="smb-os-discovery, ssl-cert" style="width:210px" spellcheck="false"></span></label>
          </fieldset>

          <fieldset><legend>Velocità e output</legend>
            <label class="opt"><span>Timing
              <select id="nmTiming" style="width:auto;padding:1px 4px" aria-label="Timing">
                <option value="0">T0 paranoico</option><option value="1">T1 furtivo</option><option value="2">T2 cortese</option>
                <option value="3" selected>T3 normale</option><option value="4">T4 aggressivo</option><option value="5">T5 massimo</option>
              </select></span></label>
            <label class="opt"><input type="checkbox" id="on"><span>Non risolvere i nomi DNS <span class="flag">-n</span></span></label>
            <label class="opt"><input type="checkbox" id="oOpen"><span>Mostra solo le porte aperte <span class="flag">--open</span></span></label>
            <label class="opt"><input type="checkbox" id="oReason"><span>Spiega lo stato di ogni porta <span class="flag">--reason</span></span></label>
          </fieldset>

          <code class="cmd" id="nmCmd">nmap</code>
          <p class="warn" id="nmWarn" hidden></p>
          <div class="nm-actions">
            <button class="btn primary" id="nmRun">Avvia Nmap</button>
            <button class="btn" id="nmCancel" hidden>Interrompi</button>
          </div>
        </div>

        <div class="panel" style="margin-top:20px">
          <h2>Storico</h2>
          <ul class="hist" id="nmHist"><li class="small" style="padding:6px 0">Nessuna scansione Nmap ancora.</li></ul>
        </div>
      </div>

      <div class="panel" id="nmResult">
        <div class="nm-head">
          <h2 style="margin:0" id="nmResTitle">Risultati</h2>
          <div class="tabs" role="group" aria-label="Vista">
            <button class="chip" data-tab="res" aria-pressed="true">Risultati</button>
            <button class="chip" data-tab="log" aria-pressed="false">Output</button>
          </div>
        </div>
        <div class="small" id="nmResMeta" style="margin-top:4px">Scegli un target e le opzioni, poi avvia la scansione.</div>
        <div class="progress" style="margin-top:10px" id="nmProg" hidden><i id="nmBar"></i></div>
        <div id="nmTabRes"></div>
        <pre class="log" id="nmLog" hidden></pre>
      </div>
    </div>
  </section>
</main>
<div class="tip" id="tip"></div>
<div class="toast" id="toast" role="status"></div>

<script>
const $ = s => document.querySelector(s);
let networks = [], devices = [], status = {}, current = null, view = location.hash === '#nmap' ? 'nmap' : 'inv';
let filter = 'all', sortK = 'ip', sortDir = 1, selected = null, lastRunning = new Set();

const ipNum = ip => ip.split('.').reduce((a, b) => a * 256 + +b, 0);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const isNew = d => Date.now() - new Date(d.first_seen) < 864e5;
const label = d => d.custom_name || d.hostname || '';
const hashOf = sub => 'rete-' + sub.replace(/[./]/g, '-');
const netOf = sub => networks.find(n => n.subnet === sub);
const ago = iso => {
  if (!iso) return '';
  const s = (Date.now() - new Date(iso)) / 1000;
  if (s < 60) return 'adesso';
  if (s < 3600) return `${Math.floor(s/60)} min fa`;
  if (s < 86400) { const o = Math.floor(s/3600); return o === 1 ? '1 ora fa' : `${o} ore fa`; }
  return new Date(iso).toLocaleDateString('it-IT', {day:'numeric', month:'short', year:'numeric'});
};
const toast = msg => { const t = $('#toast'); t.textContent = msg; t.style.display = 'block'; clearTimeout(t._h); t._h = setTimeout(() => t.style.display = 'none', 2800); };
const api = (url, method = 'GET', body) => fetch(url, {method, headers: {'Content-Type': 'application/json'}, body: body && JSON.stringify(body)});

function subnetFromHash() {
  const h = location.hash.slice(1);
  return networks.find(n => hashOf(n.subnet) === h)?.subnet;
}

async function load() {
  networks = await api('/api/networks').then(r => r.json());
  if (!current || !netOf(current)) current = subnetFromHash() || networks[0]?.subnet || null;
  if (view === 'inv' && current && location.hash.slice(1) !== hashOf(current)) history.replaceState(null, '', '#' + hashOf(current));
  const q = current ? '?subnet=' + encodeURIComponent(current) : '';
  [devices, status] = await Promise.all([
    current ? api('/api/devices' + q).then(r => r.json()) : [],
    api('/api/status' + q).then(r => r.json())]);
  const pick = $('#nmNetPick');
  pick.length = 1;
  networks.forEach(n => pick.add(new Option(`${n.name} (${n.subnet})`, n.subnet)));
  if ($('#fType').options.length === 0) {
    for (const t of status.types) { $('#fType').add(new Option(t, t)); $('#typeFilter').add(new Option(t, t)); }
  }
  render();
}

function selectNetwork(sub, push = true) {
  if (view !== 'inv') { setView('inv'); if (sub === current) { if (push) location.hash = hashOf(sub); return; } }
  if (sub === current) return;
  current = sub; selected = null;
  $('#detailForm').hidden = true; $('#detailEmpty').hidden = false;
  $('#q').value = ''; $('#typeFilter').value = ''; filter = 'all';
  document.querySelectorAll('.chip[data-f]').forEach(x => x.setAttribute('aria-pressed', x.dataset.f === 'all'));
  if (push && location.hash.slice(1) !== hashOf(sub)) location.hash = hashOf(sub);
  devices = []; render(); load();
}
addEventListener('hashchange', () => {
  if (location.hash === '#nmap') { if (view !== 'nmap') setView('nmap'); return; }
  const s = subnetFromHash(); if (s) selectNetwork(s, false);
});

function netState(n) {
  if (status.current === n.subnet) return {txt: `${status.phase}: ${status.progress} di ${status.total}`, pct: status.total ? status.progress / status.total * 100 : 0};
  if (status.queue?.includes(n.subnet)) return {txt: 'In coda', pct: 0};
  if (status.error_subnet === n.subnet) return {txt: 'Errore nell’ultima scansione', pct: 0};
  return {txt: n.last_scan ? `Scansionata ${ago(n.last_scan)}` : 'Mai scansionata', pct: 0};
}

function renderNets() {
  $('#netlist').innerHTML = networks.map(n => {
    const st = netState(n);
    return `<li><button class="net" data-sub="${esc(n.subnet)}" aria-current="${view === 'inv' && n.subnet === current}">
      <span class="n-name">${esc(n.name)}</span>
      ${n.name !== n.subnet ? `<span class="n-sub">${esc(n.subnet)}</span>` : ''}
      <span class="n-stats"><span><span class="n-on">${n.online}</span> online di ${n.total}</span>${n.new ? `<span class="n-new">${n.new} nuov${n.new === 1 ? 'o' : 'i'}</span>` : ''}</span>
      <span class="n-state">${esc(st.txt)}</span>
      <span class="n-bar" style="width:${st.pct}%"></span>
    </button></li>`;
  }).join('');
  $('#scanAllBtn').disabled = networks.length === 0;
}

function visible() {
  const q = $('#q').value.trim().toLowerCase(), tf = $('#typeFilter').value;
  return devices.filter(d =>
    (filter === 'all' || (filter === 'on' && d.online) || (filter === 'off' && !d.online) || (filter === 'new' && isNew(d))) &&
    (!tf || d.dtype === tf) &&
    (!q || [d.ip, d.mac, d.hostname, d.custom_name, d.vendor, d.model, d.serial, d.os, d.dtype, d.location, d.notes].join(' ').toLowerCase().includes(q))
  ).sort((a, b) => {
    let x, y;
    if (sortK === 'ip') { x = ipNum(a.ip); y = ipNum(b.ip); }
    else if (sortK === 'label') { x = label(a).toLowerCase(); y = label(b).toLowerCase(); }
    else { x = a[sortK] ?? ''; y = b[sortK] ?? ''; }
    return (x > y ? 1 : x < y ? -1 : 0) * sortDir;
  });
}

function portTags(d) {
  return d.ports.map(p => {
    const n = status.port_names?.[p] || p;
    const web = {80:'http',8080:'http',8000:'http',5000:'http',443:'https',8443:'https'}[p];
    return web ? `<a class="port" href="${web}://${d.ip}${[80,443].includes(p)?'':':'+p}" target="_blank" rel="noopener" onclick="event.stopPropagation()">${esc(n)}</a>`
               : `<span class="port" title="Porta ${p}">${esc(n)}</span>`;
  }).join('');
}

function render() {
  const s = status, net = netOf(current);
  renderNets();
  const busy = s.current === current, queued = s.queue?.includes(current);
  $('#meta').textContent = s.running
    ? `Scansione in corso: ${netOf(s.current)?.name || s.current || ''}${s.queue?.length ? `, altre ${s.queue.length} in coda` : ''}`
    : `Il tuo PC: ${s.local_ip}${s.gateway ? `, gateway ${s.gateway}` : ''}`;
  $('#bar').style.width = s.running && s.total ? `${Math.round(s.progress / s.total * 100)}%` : '0';

  if (!$('#netTitle input')) $('#netTitle').innerHTML = net ? `<span>${esc(net.name)}</span><button class="linkbtn" id="renameBtn">Rinomina</button>` : 'Nessuna rete';
  $('#netNote').textContent = !net ? 'Aggiungi una rete dal pannello a sinistra.'
    : s.error_subnet === current ? `Errore: ${s.error}`
    : `${net.subnet}${net.local ? '' : '. Rete remota: MAC e produttore non sono rilevabili, i dispositivi sono identificati per IP.'}`;
  if (!$('#snmpInput')) $('#snmpLine').innerHTML = net ? (net.snmp ? `Community SNMP: <b>${esc(net.snmp)}</b>` : 'SNMP disattivato') + ' <button class="linkbtn" id="snmpBtn">Cambia</button>' : '';
  $('#scanBtn').disabled = !net || busy || queued;
  $('#scanBtn').textContent = busy ? 'Scansione in corso…' : queued ? 'In coda…' : 'Scansiona questa rete';
  $('#delNetBtn').disabled = !net || busy;
  $('#exportBtn').href = net ? '/api/export.csv?subnet=' + encodeURIComponent(net.subnet) : '#';
  document.title = net ? `${net.name} · Inventario rete` : 'Inventario rete';

  $('#cAll').textContent = devices.length;
  $('#cOn').textContent = devices.filter(d => d.online).length;
  $('#cOff').textContent = devices.filter(d => !d.online).length;
  $('#cNew').textContent = devices.filter(isNew).length;

  renderMap();
  const list = visible();
  $('#empty').hidden = devices.length > 0;
  $('#rows').innerHTML = list.map(d => `
    <tr data-key="${esc(d.key)}" class="${d.key === selected ? 'sel' : ''}">
      <td><span class="dot ${d.online ? 'on' : ''}" title="${d.online ? 'Online' : 'Offline'}"></span></td>
      <td>${esc(d.ip)}${d.rtt_ms != null && d.online ? `<div class="small">${d.rtt_ms} ms</div>` : ''}</td>
      <td><span class="name">${esc(label(d)) || '<span class="small">senza nome</span>'}</span>${isNew(d) ? '<span class="badge-new">nuovo</span>' : ''}
          ${d.custom_name && d.hostname ? `<div class="small">${esc(d.hostname)}</div>` : ''}
          ${d.location ? `<div class="small">${esc(d.location)}</div>` : ''}</td>
      <td>${esc(d.mac) || '<span class="small">non rilevato</span>'}</td>
      <td>${esc(d.vendor)}${d.model ? `<div class="small">${esc(d.model)}</div>` : ''}</td>
      <td>${esc(d.dtype)}${d.os && d.os !== d.dtype ? `<div class="small">${esc(d.os.length > 40 ? d.os.slice(0, 40) + '…' : d.os)}</div>` : ''}</td>
      <td><div class="ports">${portTags(d)}</div></td>
      <td>${d.online ? '<span class="small">online</span>' : esc(ago(d.last_seen))}</td>
    </tr>`).join('');
  document.querySelectorAll('th[data-k]').forEach(th => {
    if (th.dataset.k === sortK) th.setAttribute('aria-sort', sortDir > 0 ? 'ascending' : 'descending');
    else th.removeAttribute('aria-sort');
  });

  const ev = s.events || [];
  const names = {nuovo:'Nuovo dispositivo', offline:'Andato offline', tornato_online:'Tornato online', ip_cambiato:'IP cambiato'};
  $('#events').innerHTML = ev.length ? ev.map(e => {
    const d = devices.find(x => x.key === e.key);
    return `<li><span class="ev-kind ev-${e.kind}">${names[e.kind] || e.kind}</span> ${esc(d ? label(d) : '')}
      <div class="small">${esc(e.detail)}, ${esc(ago(e.ts))}</div></li>`;
  }).join('') : '<li class="small">Nessuna variazione registrata in questa rete.</li>';
}

function renderMap() {
  if (!current) { $('#grid').innerHTML = ''; $('#mapTitle').textContent = 'Mappa indirizzi'; return; }
  const [base, bits] = current.split('/');
  const full = 2 ** (32 - +bits), size = Math.min(full, 1024), start = ipNum(base);
  $('#mapTitle').textContent = `Mappa indirizzi${full > 1024 ? ' (primi 1024)' : ''}`;
  const byIp = {}; devices.forEach(d => { if (!byIp[d.ip] || d.online) byIp[d.ip] = d; });
  let html = '';
  const first = full <= 2 ? 0 : 1, last = full <= 2 ? size : size - 1;
  for (let i = first; i < last; i++) {
    const n = start + i, ip = [n >>> 24, n >> 16 & 255, n >> 8 & 255, n & 255].join('.');
    const d = byIp[ip];
    let cls = 'cell';
    if (d) cls += ip === status.gateway ? ' gw' : d.online ? ' on' : ' offd';
    if (d && isNew(d)) cls += ' nw';
    if (d && d.key === selected) cls += ' sel';
    html += `<button class="${cls}" data-ip="${ip}" ${d ? `data-key="${esc(d.key)}"` : 'tabindex="-1"'} aria-label="${ip}">${n & 255}</button>`;
  }
  $('#grid').innerHTML = html;
}

function uptime(ticks) {
  const s = Math.floor(ticks / 100), g = Math.floor(s / 86400), o = Math.floor(s % 86400 / 3600);
  return g ? `${g} giorn${g === 1 ? 'o' : 'i'}, ${o} ore` : `${o} ore, ${Math.floor(s % 3600 / 60)} min`;
}
function detailHtml(d) {
  const x = d.details || {}, sn = x.snmp || {}, ht = x.http || {}, up = x.upnp || {}, md = x.mdns || {};
  const row = (k, v) => v || v === 0 ? `<dt>${k}</dt><dd>${esc(v)}</dd>` : '';
  let out = row('IP', d.ip) + row('MAC', d.mac || '–') + row('Hostname', d.hostname || '–')
    + row('Produttore', d.vendor) + row('Modello', d.model) + row('Seriale', d.serial) + row('Sistema', d.os)
    + row('Tipo rilevato', d.auto_type)
    + row('Primo visto', new Date(d.first_seen).toLocaleString('it-IT'))
    + row('Ultimo visto', new Date(d.last_seen).toLocaleString('it-IT'));
  let more = row('Nome DNS', x.dns) + row('Nome NetBIOS', x.netbios) + row('Dominio o gruppo', x.workgroup)
    + row('Nome Desktop remoto', x.rdp) + row('Pagina web', ht.title) + row('Server web', ht.server)
    + row('Certificato', [ht.cert?.cn, ht.cert?.org].filter(Boolean).join(', ')) + row('SSH', x.ssh)
    + row('Nome UPnP', up.friendly) + row('Nome Bonjour', md.name) + row('Servizi Bonjour', (md.services || []).join(', '));
  let snmp = row('Nome', sn.name) + row('Descrizione', sn.descr) + row('Posizione', sn.location) + row('Contatto', sn.contact)
    + row('Firmware', sn.ent_fw) + (sn.uptime != null ? row('Acceso da', uptime(sn.uptime)) : '')
    + (sn.pages != null ? row('Pagine stampate', Number(sn.pages).toLocaleString('it-IT')) : '');
  out = `<dl>${out}</dl>`;
  if (more) out += `<div class="sect">Rilevato in rete</div><dl>${more}</dl>`;
  if (snmp) out += `<div class="sect">SNMP</div><dl>${snmp}</dl>`;
  if (x.nmap) {
    const nm = x.nmap;
    out += `<div class="sect">Nmap, ${esc(new Date(nm.when).toLocaleString('it-IT'))}</div><dl>`
      + row('Sistema', nm.os)
      + (nm.ports || []).map(p => row(`${p.port}/${p.proto}`, [p.service, p.version].filter(Boolean).join(', ') || p.state)).join('')
      + (nm.ports?.length ? '' : row('Porte aperte', 'nessuna')) + '</dl>';
  }
  if (sn.supplies?.length) {
    out += '<div class="sect">Materiali di consumo</div>' + sn.supplies.map(s => s.pct == null
      ? `<div class="supply">${esc(s.name)}: <span class="small">${esc(s.state || 'livello non disponibile')}</span></div>`
      : `<div class="supply">${esc(s.name)} <b>${s.pct}%</b><div class="track"><div class="fill ${s.pct <= 5 ? 'empty' : s.pct <= 20 ? 'low' : ''}" style="width:${Math.max(s.pct, 2)}%"></div></div></div>`).join('');
  }
  return out;
}

function select(key) {
  selected = key;
  const d = devices.find(x => x.key === key);
  $('#detailEmpty').hidden = !!d; $('#detailForm').hidden = !d;
  if (d) {
    $('#detailInfo').innerHTML = detailHtml(d);
    $('#fName').value = d.custom_name; $('#fType').value = d.dtype;
    $('#fLoc').value = d.location; $('#fNotes').value = d.notes;
    if (innerWidth < 1000) $('#detail').scrollIntoView({behavior: 'smooth'});
  }
  render();
}

// ---- eventi
$('#netlist').addEventListener('click', e => { const b = e.target.closest('.net'); if (b) selectNetwork(b.dataset.sub); });
$('#rows').addEventListener('click', e => { const tr = e.target.closest('tr'); if (tr) select(tr.dataset.key); });
$('#grid').addEventListener('click', e => { const c = e.target.closest('.cell'); if (c?.dataset.key) select(c.dataset.key); });
$('#grid').addEventListener('mousemove', e => {
  const c = e.target.closest('.cell'), t = $('#tip');
  if (!c) return t.style.display = 'none';
  const d = devices.find(x => x.key === c.dataset.key);
  t.innerHTML = d ? `<b>${esc(c.dataset.ip)}</b> ${esc(label(d))}<br>${esc(d.dtype)}${d.vendor ? ', ' + esc(d.vendor) : ''}<br>${d.online ? 'Online' : 'Offline da ' + esc(ago(d.last_seen))}`
                  : `<b>${esc(c.dataset.ip)}</b> libero`;
  t.style.display = 'block';
  t.style.left = Math.min(e.clientX + 14, innerWidth - 270) + 'px'; t.style.top = e.clientY + 14 + 'px';
});
$('#grid').addEventListener('mouseleave', () => $('#tip').style.display = 'none');

document.querySelectorAll('.chip[data-f]').forEach(b => b.onclick = () => {
  filter = b.dataset.f;
  document.querySelectorAll('.chip[data-f]').forEach(x => x.setAttribute('aria-pressed', x === b));
  render();
});
document.querySelectorAll('th[data-k]').forEach(th => th.onclick = () => {
  sortDir = sortK === th.dataset.k ? -sortDir : 1; sortK = th.dataset.k; render();
});
$('#q').oninput = render; $('#typeFilter').onchange = render;

async function startScan(body) {
  const r = await api('/api/scan', 'POST', body);
  if (!r.ok) return toast((await r.json()).error || 'Scansione non avviata');
  await load(); poll();
}
$('#scanBtn').onclick = () => startScan({subnet: current});
$('#scanAllBtn').onclick = () => startScan({all: true});

$('#addBtn').onclick = async () => {
  const r = await api('/api/networks', 'POST', {subnet: $('#nSub').value, name: $('#nName').value, scan: $('#nScan').checked});
  const data = await r.json();
  if (!r.ok) { $('#nErr').textContent = data.error; $('#nErr').hidden = false; return; }
  $('#nErr').hidden = true; $('#nSub').value = ''; $('#nName').value = ''; $('#addnet').open = false;
  toast($('#nScan').checked ? 'Rete aggiunta, scansione avviata' : 'Rete aggiunta');
  await load(); selectNetwork(data.subnet); poll();
};
['#nSub', '#nName'].forEach(s => $(s).addEventListener('keydown', e => { if (e.key === 'Enter') $('#addBtn').click(); }));

$('#netTitle').addEventListener('click', e => {
  if (e.target.id !== 'renameBtn') return;
  const net = netOf(current);
  $('#netTitle').innerHTML = `<input id="renameInput" aria-label="Nome della rete" value="${esc(net.name)}">`;
  const inp = $('#renameInput'); inp.focus(); inp.select();
  let done = false;
  const finish = async save => {
    if (done) return; done = true;
    const name = inp.value.trim();
    if (save && name && name !== net.name) { await api('/api/networks/rename', 'POST', {subnet: net.subnet, name}); toast('Rete rinominata'); }
    $('#netTitle').innerHTML = ''; await load();
  };
  inp.onkeydown = ev => { if (ev.key === 'Enter') finish(true); if (ev.key === 'Escape') finish(false); };
  inp.onblur = () => finish(true);
});

$('#snmpLine').addEventListener('click', e => {
  if (e.target.id !== 'snmpBtn') return;
  const net = netOf(current);
  $('#snmpLine').innerHTML = `Community SNMP: <input id="snmpInput" aria-label="Community SNMP" value="${esc(net.snmp ?? 'public')}" placeholder="vuoto = disattivato">`;
  const inp = $('#snmpInput'); inp.focus(); inp.select();
  let done = false;
  const finish = async save => {
    if (done) return; done = true;
    if (save && inp.value.trim() !== (net.snmp ?? '')) { await api('/api/networks/rename', 'POST', {subnet: net.subnet, snmp: inp.value.trim()}); toast('Community salvata: vale dalla prossima scansione'); }
    $('#snmpLine').innerHTML = ''; await load();
  };
  inp.onkeydown = ev => { if (ev.key === 'Enter') finish(true); if (ev.key === 'Escape') finish(false); };
  inp.onblur = () => finish(true);
});

$('#delNetBtn').onclick = async () => {
  const net = netOf(current); if (!net) return;
  if (!confirm(`Eliminare la rete “${net.name}” (${net.subnet}) con tutti i suoi ${net.total} dispositivi, nomi e note? L’operazione non si può annullare.`)) return;
  const r = await api('/api/networks?subnet=' + encodeURIComponent(net.subnet), 'DELETE');
  if (!r.ok) return toast((await r.json()).error);
  toast('Rete eliminata'); current = null; history.replaceState(null, '', location.pathname); await load();
};

$('#saveBtn').onclick = async () => {
  await api('/api/device/' + encodeURIComponent(selected), 'POST',
    {custom_name: $('#fName').value, dtype: $('#fType').value, location: $('#fLoc').value, notes: $('#fNotes').value});
  toast('Dispositivo salvato'); await load();
};
$('#delBtn').onclick = async () => {
  if (!confirm('Rimuovere questo dispositivo dall’inventario? Se è ancora in rete ricomparirà alla prossima scansione.')) return;
  await api('/api/device/' + encodeURIComponent(selected), 'DELETE');
  selected = null; $('#detailForm').hidden = true; $('#detailEmpty').hidden = false;
  toast('Dispositivo rimosso'); await load();
};

// =============================================================== Nmap
let nm = {status: null, jobId: null, job: null, outLen: 0, tab: 'res', timer: null, previewT: null};
const NM_PRESETS = {
  quick:    {scan: 'sT', ports: 'fast', timing: 4},
  services: {scan: 'sT', ports: 'default', sV: true, timing: 4},
  full:     {scan: 'sS', ports: 'all', sV: true, sC: true, O: true, timing: 4},
  udp:      {scan: 'sU', ports: 'top', top: 50, timing: 4},
  ping:     {scan: 'sn'},
};
const CAT_LABELS = {default: 'predefiniti', safe: 'sicuri', discovery: 'scoperta', version: 'versione', auth: 'autenticazione', broadcast: 'broadcast', vuln: 'vulnerabilità'};

function setView(v) {
  view = v;
  $('#invView').hidden = $('#invAside').hidden = v !== 'inv';
  $('#nmapView').hidden = v !== 'nmap';
  $('#nmapNav').setAttribute('aria-current', v === 'nmap');
  if (v === 'nmap') {
    if (location.hash !== '#nmap') location.hash = 'nmap';
    nmapEnter();
  } else if (current && location.hash.slice(1) !== hashOf(current)) location.hash = hashOf(current);
  renderNets();
}
$('#nmapNav').onclick = () => setView('nmap');

function nmOptions() {
  const v = id => $(id).value, c = id => $(id).checked;
  return {
    scan: document.querySelector('input[name=scan]:checked').value,
    ports: document.querySelector('input[name=ports]:checked').value,
    top: +v('#nmTop'), plist: v('#nmPlist'),
    Pn: c('#oPn'), sV: c('#osV'), intensity: +v('#nmIntensity'), O: c('#oO'), sC: c('#osC'), traceroute: c('#oTrace'),
    categories: [...document.querySelectorAll('#nmCats input:checked')].map(i => i.value), scripts: v('#nmScripts'),
    timing: +v('#nmTiming'), n: c('#on'), open: c('#oOpen'), reason: c('#oReason'),
  };
}
function nmApply(o) {
  const set = (sel, val) => { const el = document.querySelector(sel); if (el) el.checked = true; };
  set(`input[name=scan][value=${o.scan || 'sT'}]`); set(`input[name=ports][value=${o.ports || 'default'}]`);
  $('#nmTop').value = o.top || 200; $('#nmPlist').value = o.plist || '';
  $('#oPn').checked = !!o.Pn; $('#osV').checked = !!o.sV; $('#nmIntensity').value = o.intensity ?? 7;
  $('#oO').checked = !!o.O; $('#osC').checked = !!o.sC; $('#oTrace').checked = !!o.traceroute;
  document.querySelectorAll('#nmCats input').forEach(i => i.checked = (o.categories || []).includes(i.value));
  $('#nmScripts').value = o.scripts || ''; $('#nmTiming').value = o.timing ?? 3;
  $('#on').checked = !!o.n; $('#oOpen').checked = !!o.open; $('#oReason').checked = !!o.reason;
  nmFormChanged();
}

function nmFormChanged() {
  const sn = document.querySelector('input[name=scan]:checked').value === 'sn';
  document.querySelectorAll('#fsPorts input, #fsScripts input, .need-ports input, .need-ports select').forEach(i => i.disabled = sn);
  document.querySelectorAll('#fsPorts .opt, #fsScripts .opt, #fsScripts .cats label, .need-ports').forEach(l => l.classList.toggle('off', sn));
  clearTimeout(nm.previewT);
  nm.previewT = setTimeout(nmPreview, 150);
}
async function nmPreview() {
  const r = await api('/api/nmap/preview', 'POST', {target: $('#nmTarget').value || 'TARGET', options: nmOptions()}).then(r => r.json());
  const cmd = $('#nmCmd');
  cmd.classList.toggle('bad', !!(r.error));
  cmd.textContent = r.error || r.command || '';
  const s = nm.status || {};
  const warn = r.admin_needed && !s.admin
    ? (s.windows ? 'Queste opzioni richiedono Npcap e, se è installato in modalità solo amministratori, di avviare NetInventory come amministratore.'
                 : 'Queste opzioni richiedono privilegi di root: avvia NetInventory con sudo, altrimenti Nmap si fermerà con un errore.')
    : '';
  $('#nmWarn').textContent = warn; $('#nmWarn').hidden = !warn;
}

async function nmapEnter() {
  await nmStatus();
  if (!$('#nmTarget').value && current) $('#nmTarget').value = current;
  nmFormChanged(); nmHistory();
  if (!nm.jobId && nm.status?.running) nmOpen(nm.status.running.id);
}
async function nmStatus() {
  const s = nm.status = await api('/api/nmap/status').then(r => r.json());
  $('#nmMissing').hidden = s.available || !!s.blocked;
  $('#nmBlocked').hidden = !s.blocked; $('#nmBlocked').textContent = s.blocked || '';
  $('#nmMain').hidden = !s.available || !!s.blocked;
  $('#nmInfo').textContent = s.available ? `Nmap ${s.version}, ${s.admin ? 'avviato come amministratore' : 'avviato senza privilegi di amministratore'}` : 'Nmap non trovato';
  if (!$('#nmCats').children.length) $('#nmCats').innerHTML = s.categories.map(c =>
    `<label class="opt" style="margin:2px 0"><input type="checkbox" value="${c}"><span>${CAT_LABELS[c] || c}</span></label>`).join('');
  nmNav();
}
function nmNav() {
  const s = nm.status, run = s?.running;
  $('#nmapNavState').textContent = !s ? 'Porte, servizi e sistemi operativi' : s.blocked ? 'Disattivata' :
    !s.available ? 'Nmap non installato' : run ? `In corso, ${Math.round(run.progress)}%` : `Nmap ${s.version}`;
  $('#nmapNavBar').style.width = run ? Math.max(run.progress, 3) + '%' : '0';
}
$('#nmRecheck').onclick = async () => { await nmStatus(); if (nm.status.available) { toast('Nmap trovato'); nmapEnter(); } else toast('Nmap ancora non trovato'); };

document.querySelector('.nm-form').addEventListener('input', nmFormChanged);
document.querySelector('.nm-form').addEventListener('change', nmFormChanged);
$('#nmTop').addEventListener('focus', () => document.querySelector('input[name=ports][value=top]').checked = true);
$('#nmPlist').addEventListener('focus', () => document.querySelector('input[name=ports][value=custom]').checked = true);
document.querySelectorAll('[data-preset]').forEach(b => b.onclick = () => { nmApply(NM_PRESETS[b.dataset.preset]); toast(`Preset: ${b.textContent}`); });
$('#nmNetPick').onchange = e => { if (e.target.value) { $('#nmTarget').value = e.target.value; e.target.value = ''; nmFormChanged(); } };
$('#nmTarget').addEventListener('keydown', e => { if (e.key === 'Enter') $('#nmRun').click(); });

$('#nmRun').onclick = async () => {
  const r = await api('/api/nmap/run', 'POST', {target: $('#nmTarget').value, options: nmOptions(), subnet: current});
  const d = await r.json();
  if (!r.ok) return toast(d.error || 'Nmap non avviato');
  nmTab('log'); await nmOpen(d.id); nmHistory();
};
$('#nmCancel').onclick = async () => { await api('/api/nmap/cancel', 'POST', {}); toast('Interruzione richiesta'); };

function nmTab(t) {
  nm.tab = t;
  document.querySelectorAll('[data-tab]').forEach(b => b.setAttribute('aria-pressed', b.dataset.tab === t));
  $('#nmTabRes').hidden = t !== 'res'; $('#nmLog').hidden = t !== 'log';
}
document.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => nmTab(b.dataset.tab));

async function nmOpen(id) {
  clearTimeout(nm.timer);
  nm.jobId = id; nm.outLen = 0; $('#nmLog').textContent = '';
  await nmPoll();
}
async function nmPoll() {
  clearTimeout(nm.timer);
  if (!nm.jobId) return;
  const r = await api(`/api/nmap/job?id=${nm.jobId}&from=${nm.outLen}`);
  if (!r.ok) { nm.jobId = null; return; }
  const j = nm.job = await r.json();
  if (j.output) {
    const log = $('#nmLog'), atEnd = log.scrollTop + log.clientHeight >= log.scrollHeight - 30;
    log.textContent += j.output; nm.outLen = j.output_len;
    if (atEnd) log.scrollTop = log.scrollHeight;
  }
  const running = j.status === 'in corso';
  $('#nmResTitle').textContent = `Scansione di ${j.target}`;
  const dur = j.results?.stats?.elapsed ? `, ${Number(j.results.stats.elapsed).toLocaleString('it-IT')} s` : '';
  $('#nmResMeta').innerHTML = `<code style="font:12px ui-monospace,Consolas,monospace">${esc(j.command)}</code><br>${esc(new Date(j.started).toLocaleString('it-IT'))}, ${esc(j.status)}${dur}`;
  $('#nmProg').hidden = !running; $('#nmBar').style.width = (j.progress || 2) + '%';
  $('#nmRun').hidden = running; $('#nmCancel').hidden = !running;
  nmRenderResults(j);
  document.querySelectorAll('.hist .h-open').forEach(b => b.setAttribute('aria-current', +b.dataset.id === j.id));
  if (nm.status) { nm.status.running = running ? {id: j.id, progress: j.progress || 0} : null; nmNav(); }
  if (running) nm.timer = setTimeout(nmPoll, 1000);
  else if (nm.wasRunning === j.id) { nm.wasRunning = null; nmTab('res'); nmHistory(); toast(`Nmap ${j.status}`); }
  if (running) nm.wasRunning = j.id;
}

function nmRenderResults(j) {
  const box = $('#nmTabRes');
  if (!j.results) {
    box.innerHTML = `<p class="small">${j.status === 'in corso' ? 'I risultati compaiono qui al termine della scansione. Intanto puoi seguire l’output.' : 'Nessun risultato strutturato: controlla la scheda Output.'}</p>`;
    return;
  }
  const {hosts, stats} = j.results;
  const scr = s => `<details class="script"><summary>${esc(s.id)}</summary><pre>${esc(s.output)}</pre></details>`;
  box.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-top:12px">
      <span><b>${stats.up}</b> host attivi su ${stats.total}</span>
      ${hosts.length ? '<button class="btn" id="nmImport">Importa nell’inventario</button>' : ''}
    </div>` + (hosts.length ? hosts.map(hst => {
    const open = hst.ports.filter(p => p.state.startsWith('open')).length;
    return `<div class="host">
      <div class="host-h"><b>${esc(hst.ip || '')}</b>
        ${hst.hostnames.length ? `<span>${esc(hst.hostnames.join(', '))}</span>` : ''}
        ${hst.mac ? `<span class="small">${esc(hst.mac)}${hst.mac_vendor ? ', ' + esc(hst.mac_vendor) : ''}</span>` : ''}
        ${hst.os ? `<span class="small">${esc(hst.os)} (${hst.os_accuracy}%)</span>` : ''}
        <span class="small">${hst.ports.length ? `${open} port${open === 1 ? 'a aperta' : 'e aperte'}` : ''}</span>
      </div>
      ${hst.ports.length ? `<div style="overflow-x:auto"><table><thead><tr><th>Porta</th><th>Stato</th><th>Servizio</th><th>Versione</th></tr></thead><tbody>
        ${hst.ports.map(p => `<tr><td>${p.port}/${esc(p.proto)}</td>
          <td class="st-${esc(p.state.split('|')[0])}">${esc(p.state)}${p.reason && $('#oReason').checked ? `<div class="small">${esc(p.reason)}</div>` : ''}</td>
          <td>${esc(p.service)}</td><td>${esc(p.version)}${p.scripts.map(scr).join('')}</td></tr>`).join('')}
      </tbody></table></div>` : ''}
      ${hst.scripts.length ? `<div style="padding:6px 14px 10px">${hst.scripts.map(scr).join('')}</div>` : ''}
      ${hst.trace ? `<details class="script" style="padding:0 14px 10px"><summary>Percorso (${hst.trace.length} salti)</summary><pre>${esc(hst.trace.map(t => `${t.ttl}  ${t.ip}  ${t.rtt || ''} ms  ${t.host}`).join('\n'))}</pre></details>` : ''}
    </div>`;
  }).join('') : '<p class="small">Nessun host attivo. Se sai che il dispositivo è acceso, prova con l’opzione «Salta il ping» (-Pn).</p>');
  const ib = $('#nmImport');
  if (ib) ib.onclick = async () => {
    const r = await api('/api/nmap/import', 'POST', {id: j.id}); const d = await r.json();
    if (!r.ok) return toast(d.error);
    toast(`Inventario: ${d.updated} aggiornati, ${d.created} aggiunti${d.skipped ? `, ${d.skipped} fuori dalle reti salvate` : ''}`);
    load();
  };
}

async function nmHistory() {
  const rows = await api('/api/nmap/history').then(r => r.json());
  $('#nmHist').innerHTML = rows.length ? rows.map(r => `<li>
      <button class="h-open" data-id="${r.id}" aria-current="${r.id === nm.jobId}">
        <span class="h-t">${esc(r.target)}</span>
        <div class="small">${esc(new Date(r.started).toLocaleString('it-IT', {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit'}))}, ${esc(r.status)}${r.up != null ? `, ${r.up} host` : ''}</div>
        <div class="small" style="overflow-wrap:anywhere">${esc(r.command.replace(/^nmap /, ''))}</div>
      </button>
      <button class="h-del" data-id="${r.id}" aria-label="Elimina dallo storico" title="Elimina dallo storico">✕</button></li>`).join('')
    : '<li class="small" style="padding:6px 0">Nessuna scansione Nmap ancora.</li>';
}
$('#nmHist').addEventListener('click', async e => {
  const del = e.target.closest('.h-del'), op = e.target.closest('.h-open');
  if (del) {
    const r = await api('/api/nmap/job?id=' + del.dataset.id, 'DELETE');
    if (!r.ok) return toast((await r.json()).error);
    if (+del.dataset.id === nm.jobId) { nm.jobId = null; $('#nmTabRes').innerHTML = ''; $('#nmLog').textContent = ''; $('#nmResTitle').textContent = 'Risultati'; $('#nmResMeta').textContent = ''; }
    nmHistory();
  } else if (op) {
    await nmOpen(+op.dataset.id);
    const j = nm.job; if (j) { $('#nmTarget').value = j.target; nmApply(j.options || {}); }
    nmTab(j?.status === 'in corso' ? 'log' : 'res');
  }
});

$('#nmDevBtn').onclick = () => {
  const d = devices.find(x => x.key === selected); if (!d) return;
  $('#nmTarget').value = d.ip; setView('nmap');
};

let pollTimer;
async function poll() {
  clearTimeout(pollTimer);
  await load();
  const running = new Set([status.current, ...(status.queue || [])].filter(Boolean));
  for (const sub of lastRunning) if (!running.has(sub) && status.error_subnet !== sub) {
    const n = netOf(sub); if (n) toast(`Scansione completata: ${n.name}, ${n.online} online`);
  }
  lastRunning = running;
  pollTimer = setTimeout(poll, status.running ? 1000 : 15000);
}
setView(view);
poll();
setInterval(() => { if (view === 'nmap' || nm.status?.running) api('/api/nmap/status').then(r => r.json()).then(s => { if (nm.status) { nm.status.running = s.running; nmNav(); } }); }, 5000);
nmStatus();
</script>
</body>
</html>
'''


class Handler(BaseHTTPRequestHandler):
    bind_host = "127.0.0.1"

    def nmap_blocked(self):
        if Handler.bind_host not in LOOPBACK_HOSTS:
            return ("La sezione Nmap è disattivata perché la dashboard è raggiungibile da altri PC "
                    "(--host " + Handler.bind_host + "). Avviala senza --host per usarla.")
        return None
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def ok(self, obj, code=200):
        self.send(code, json.dumps(obj))

    def err(self, msg, code=400):
        self.send(code, json.dumps({"error": msg}))

    def body_json(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return {}

    def query(self):
        return {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}

    @staticmethod
    def devices(subnet=None):
        with _db_lock, db() as c:
            if subnet:
                rows = [dict(r) for r in c.execute("SELECT * FROM devices WHERE subnet=?", (subnet,))]
            else:
                rows = [dict(r) for r in c.execute("SELECT * FROM devices")]
        for r in rows:
            r["ports"] = json.loads(r["ports"] or "[]")
            try:
                r["details"] = json.loads(r.get("details") or "{}")
            except ValueError:
                r["details"] = {}
        return rows

    @staticmethod
    def networks():
        since = (datetime.now() - timedelta(days=1)).isoformat(timespec="seconds")
        my_ip = ipaddress.ip_address(local_ip())
        with _db_lock, db() as c:
            rows = [dict(r) for r in c.execute("""
                SELECT n.subnet, n.name, n.created, n.last_scan, n.snmp,
                       COUNT(d.key) AS total, COALESCE(SUM(d.online), 0) AS online,
                       COALESCE(SUM(d.first_seen > ?), 0) AS new
                FROM networks n LEFT JOIN devices d ON d.subnet = n.subnet
                GROUP BY n.subnet ORDER BY n.name COLLATE NOCASE""", (since,))]
        for r in rows:
            r["local"] = my_ip in ipaddress.ip_network(r["subnet"])
        return rows

    def do_GET(self):
        path, q = urlparse(self.path).path, self.query()
        if path == "/":
            return self.send(200, DASHBOARD_HTML, "text/html; charset=utf-8")
        if path == "/api/networks":
            return self.ok(self.networks())
        if path == "/api/devices":
            return self.ok(self.devices(q.get("subnet")))
        if path == "/api/status":
            with _db_lock, db() as c:
                ev = [dict(r) for r in c.execute(
                    "SELECT * FROM events WHERE subnet=? ORDER BY id DESC LIMIT 40", (q.get("subnet", ""),))]
            return self.ok({**scan_state, "local_ip": local_ip(), "gateway": default_gateway(),
                            "types": DEVICE_TYPES, "port_names": COMMON_PORTS, "events": ev})
        if path == "/api/nmap/status":
            p, v = find_nmap()
            run = None
            if nmap_job["running"]:
                run = {"id": nmap_job["id"], "progress": nmap_job.get("progress", 0)}
            return self.ok({"available": bool(p), "path": p, "version": v, "admin": is_admin(),
                            "windows": IS_WINDOWS, "blocked": self.nmap_blocked(), "running": run,
                            "categories": NMAP_CATEGORIES})
        if path == "/api/nmap/history":
            with _db_lock, db() as c:
                rows = [dict(r) for r in c.execute(
                    "SELECT id, started, finished, target, command, status, subnet, results FROM nmap_scans "
                    "ORDER BY id DESC LIMIT 100")]
            for r in rows:
                res = json.loads(r.pop("results") or "null")
                r["up"] = res["stats"]["up"] if res else None
            return self.ok(rows)
        if path == "/api/nmap/job":
            with _db_lock, db() as c:
                r = c.execute("SELECT * FROM nmap_scans WHERE id=?", (q.get("id"),)).fetchone()
            if not r:
                return self.err("Scansione non trovata", 404)
            r = dict(r)
            start = int(q.get("from", 0) or 0)
            out = r.pop("output") or ""
            r["output"], r["output_len"] = out[start:], len(out)
            r["results"] = json.loads(r["results"]) if r["results"] else None
            r["options"] = json.loads(r["options"] or "{}")
            if nmap_job["running"] and nmap_job["id"] == r["id"]:
                r["progress"] = nmap_job.get("progress", 0)
            return self.ok(r)
        if path == "/api/export.csv":
            subnet = q.get("subnet")
            names = {n["subnet"]: n["name"] for n in self.networks()}
            buf = io.StringIO()
            buf.write("\ufeff")  # BOM per Excel
            w = csv.writer(buf, delimiter=";")
            cols = ["custom_name", "ip", "mac", "hostname", "vendor", "model", "serial", "os", "dtype",
                    "location", "notes", "ports", "online", "first_seen", "last_seen"]
            w.writerow(["Rete", "Subnet", "Nome", "IP", "MAC", "Hostname", "Produttore", "Modello", "Seriale",
                        "Sistema", "Tipo", "Posizione", "Note", "Porte aperte", "Online",
                        "Primo rilevamento", "Ultimo rilevamento"])
            rows = sorted(self.devices(subnet), key=lambda d: (names.get(d["subnet"], "").lower(),
                          tuple(int(x) for x in d["ip"].split("."))))
            for d in rows:
                d["ports"] = ", ".join(map(str, d["ports"]))
                d["online"] = "Sì" if d["online"] else "No"
                for k in ("model", "serial", "os"):
                    d[k] = d.get(k) or ""
                w.writerow([names.get(d["subnet"], ""), d["subnet"]] + [d[k] for k in cols])
            tag = re.sub(r"[^\w.-]+", "-", names.get(subnet, subnet)) if subnet else "tutte-le-reti"
            fname = f"inventario-{tag}-{datetime.now():%Y%m%d}.csv"
            return self.send(200, buf.getvalue(), "text/csv; charset=utf-8",
                             {"Content-Disposition": f'attachment; filename="{fname}"'})
        self.err("not found", 404)

    def do_POST(self):
        path, data = urlparse(self.path).path, self.body_json()
        if path == "/api/networks":
            try:
                sub = add_network(str(data.get("subnet", "")), str(data.get("name", "")))
            except ValueError as e:
                return self.err(str(e))
            if data.get("scan"):
                enqueue_scans([sub])
            return self.ok({"subnet": sub})
        if path.startswith("/api/nmap/"):
            blocked = self.nmap_blocked()
            if blocked:
                return self.err(blocked, 403)
            if path == "/api/nmap/preview":
                try:
                    args, tokens = nmap_build(data.get("target", ""), data.get("options", {}))
                    return self.ok({"command": "nmap " + " ".join(args + tokens), "admin_needed": nmap_needs_admin(args)})
                except (ValueError, TypeError) as e:
                    return self.ok({"error": str(e)})
            if path == "/api/nmap/run":
                try:
                    jid, cmd = nmap_start(data.get("target", ""), data.get("options", {}), data.get("subnet"))
                except (ValueError, TypeError) as e:
                    return self.err(str(e))
                except RuntimeError as e:
                    return self.err(str(e), 409)
                return self.ok({"id": jid, "command": cmd}, 202)
            if path == "/api/nmap/cancel":
                proc = nmap_job.get("proc")
                if nmap_job["running"] and proc:
                    nmap_job["cancelled"] = True
                    proc.terminate()
                return self.ok({"ok": True})
            if path == "/api/nmap/import":
                try:
                    return self.ok(nmap_import(int(data.get("id", 0))))
                except ValueError as e:
                    return self.err(str(e))
            return self.err("not found", 404)
        if path == "/api/networks/rename":
            with _db_lock, db() as c:
                if "name" in data:
                    name = str(data["name"]).strip()[:80]
                    if not name:
                        return self.err("Il nome non può essere vuoto")
                    c.execute("UPDATE networks SET name=? WHERE subnet=?", (name, data.get("subnet")))
                if "snmp" in data:
                    c.execute("UPDATE networks SET snmp=? WHERE subnet=?",
                              (str(data["snmp"]).strip()[:64], data.get("subnet")))
            return self.ok({"ok": True})
        if path == "/api/scan":
            if data.get("all"):
                subs = all_subnets()
            elif data.get("subnet") and network_exists(data["subnet"]):
                subs = [data["subnet"]]
            else:
                return self.err("Rete sconosciuta: aggiungila prima di scansionarla")
            enqueue_scans(subs)
            return self.ok({"queued": subs}, 202)
        if path.startswith("/api/device/"):
            key = unquote(path[len("/api/device/"):])
            fields = {k: str(data[k])[:500] for k in ("custom_name", "dtype", "location", "notes") if k in data}
            if not fields:
                return self.err("nessun campo")
            with _db_lock, db() as c:
                c.execute(f"UPDATE devices SET {', '.join(f'{k}=?' for k in fields)} WHERE key=?",
                          (*fields.values(), key))
            return self.ok({"ok": True})
        self.err("not found", 404)

    def do_DELETE(self):
        path, q = urlparse(self.path).path, self.query()
        if path.startswith("/api/device/"):
            key = unquote(path[len("/api/device/"):])
            with _db_lock, db() as c:
                c.execute("DELETE FROM devices WHERE key=?", (key,))
            return self.ok({"ok": True})
        if path == "/api/nmap/job":
            if nmap_job["running"] and str(nmap_job["id"]) == q.get("id"):
                return self.err("Interrompi prima la scansione in corso", 409)
            with _db_lock, db() as c:
                c.execute("DELETE FROM nmap_scans WHERE id=?", (q.get("id"),))
            return self.ok({"ok": True})
        if path == "/api/networks":
            sub = q.get("subnet", "")
            if sub == scan_state["current"]:
                return self.err("Attendi la fine della scansione di questa rete", 409)
            with _queue_lock:
                if sub in scan_state["queue"]:
                    scan_state["queue"].remove(sub)
            with _db_lock, db() as c:
                for t in ("devices", "events", "scans", "networks"):
                    c.execute(f"DELETE FROM {t} WHERE subnet=?", (sub,))
            return self.ok({"ok": True})
        self.err("not found", 404)


def scheduler(minutes):
    while True:
        time.sleep(minutes * 60)
        enqueue_scans(all_subnets())


def main():
    ap = argparse.ArgumentParser(description="Scanner di rete con dashboard e inventario")
    ap.add_argument("--subnet", action="append",
                    help="rete da aggiungere, es. 192.168.1.0/24 (ripetibile; le reti restano salvate)")
    ap.add_argument("--port", type=int, default=8765, help="porta della dashboard (default 8765)")
    ap.add_argument("--host", default="127.0.0.1",
                    help="indirizzo di ascolto (0.0.0.0 per renderla visibile in rete: senza password!)")
    ap.add_argument("--interval", type=int, default=0,
                    help="scansione automatica di tutte le reti ogni N minuti (0 = off)")
    ap.add_argument("--no-browser", action="store_true", help="non aprire il browser")
    args = ap.parse_args()

    init_db()
    for s in args.subnet or []:
        add_network(s)
    if not all_subnets():
        add_network(default_subnet(), "Rete locale")
    threading.Thread(target=load_oui, daemon=True).start()
    if args.interval > 0:
        threading.Thread(target=scheduler, args=(args.interval,), daemon=True).start()

    url = f"http://{'127.0.0.1' if args.host == '0.0.0.0' else args.host}:{args.port}"
    Handler.bind_host = args.host
    with _db_lock, db() as c:  # scansioni Nmap rimaste a metà da una sessione precedente
        c.execute("UPDATE nmap_scans SET status='interrotta' WHERE status='in corso'")
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    npath, nver = find_nmap()
    print(f"NetInventory avviato\n  Dashboard: {url}\n  Reti:      {', '.join(all_subnets())}\n"
          f"  Nmap:      {f'{nver} ({npath})' if npath else 'non trovato (sezione Nmap disattivata)'}\n"
          f"  Database:  {DB_PATH}\n  Ctrl+C per uscire")
    if not args.no_browser:
        threading.Timer(1, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nChiuso.")


if __name__ == "__main__":
    main()
