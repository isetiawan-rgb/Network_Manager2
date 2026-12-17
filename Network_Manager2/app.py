import os
import re
import time
import ctypes
import socket
import sqlite3
import platform
import subprocess
import threading
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, jsonify

try:
    import pydivert
    HAS_PYDIVERT = True
except ImportError:
    HAS_PYDIVERT = False

app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "network_manager.db")
IS_WINDOWS = platform.system().lower() == "windows"

# State Real-Time di Memori
live_devices = {}            # mac -> dict info perangkat
ip_to_mac = {}               # ip -> mac
cached_db_devices = {}       # mac -> dict aturan dari SQLite
cached_blocked_domains = []  # list string domain terlarang
traffic_history = []         # 25 titik data grafik throughput real-time (Download & Upload)
visited_sites = []           # Riwayat akses website real-time
system_logs = []             # Log aktivitas nyata

# Pemisahan penghitung byte & token bucket untuk Download dan Upload
window_down_bytes = {}       # mac -> akumulasi byte download per 2 detik
window_up_bytes = {}         # mac -> akumulasi byte upload per 2 detik
down_buckets = {}            # mac -> {'tokens': float, 'last': float}
up_buckets = {}              # mac -> {'tokens': float, 'last': float}

active_medium = "Radio Wave (Wi-Fi 2.4/5 GHz)"
state_lock = threading.Lock()


def add_log(level, message):
    timestamp = datetime.now().strftime("%H:%M:%S")
    with state_lock:
        system_logs.insert(0, {"time": timestamp, "level": level, "msg": message})
        if len(system_logs) > 50:
            system_logs.pop()


def record_site_visit(client_ip, client_mac, device_name, domain, protocol, status):
    ignore_suffixes = (
        ".arpa", ".local", "apple.com", "icloud.com",
        "mzstatic.com", "akadns.net", "digicert.com", "ocsp"
    )
    if any(domain.endswith(suf) for suf in ignore_suffixes):
        return

    now_str = datetime.now().strftime("%H:%M:%S")
    now_ts = time.time()

    with state_lock:
        for item in visited_sites[:8]:
            if item["ip"] == client_ip and item["domain"] == domain and (now_ts - item["ts"]) < 3.0:
                return

        visited_sites.insert(0, {
            "time": now_str,
            "ts": now_ts,
            "ip": client_ip,
            "mac": client_mac or "-",
            "device": device_name or "Perangkat Hotspot",
            "domain": domain,
            "protocol": protocol,
            "status": status
        })
        if len(visited_sites) > 60:
            visited_sites.pop()


def get_active_network_info():
    if IS_WINDOWS:
        try:
            out = subprocess.check_output(["ipconfig"], text=True, errors="ignore")
            if "192.168.137.1" in out:
                return "192.168.137.0/24", "Windows Mobile Hotspot (192.168.137.1)"
        except Exception:
            pass
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = "192.168.137.1"
    finally:
        s.close()
    parts = local_ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24", local_ip


SUBNET_CIDR, IFACE_LABEL = get_active_network_info()


# ==========================================
# DATABASE SQLITE (DENGAN KOLOM DOWNLOAD & UPLOAD TERPISAH)
# ==========================================
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            speed_limit_mbps REAL NOT NULL,
            upload_limit_mbps REAL DEFAULT 5.0,
            quota_mb REAL NOT NULL,
            used_mb REAL DEFAULT 0.0,
            status TEXT DEFAULT 'Authorized'
        )
    """)
    # Migrasi otomatis jika tabel lama belum memiliki kolom upload_limit_mbps
    cols = [row[1] for row in c.execute("PRAGMA table_info(devices)").fetchall()]
    if "upload_limit_mbps" not in cols:
        c.execute("ALTER TABLE devices ADD COLUMN upload_limit_mbps REAL DEFAULT 5.0")

    c.execute("""
        CREATE TABLE IF NOT EXISTS blocked_domains (
            domain TEXT PRIMARY KEY,
            added_at TEXT
        )
    """)
    conn.commit()
    conn.close()


def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def refresh_policy_cache():
    global cached_db_devices, cached_blocked_domains
    conn = get_db_connection()
    devs = {row["mac"].lower(): dict(row) for row in conn.execute("SELECT * FROM devices").fetchall()}
    doms = [row["domain"].lower() for row in conn.execute("SELECT domain FROM blocked_domains").fetchall()]
    conn.close()
    with state_lock:
        cached_db_devices = devs
        cached_blocked_domains = doms


# ==========================================
# CONTENT MODERATION & DEEP PACKET PARSER
# ==========================================
def sync_windows_hosts():
    if not IS_WINDOWS:
        return
    hosts_path = r"C:\Windows\System32\drivers\etc\hosts"
    marker_start = "# BEGIN NETMGR BLOCKED"
    marker_end = "# END NETMGR BLOCKED"

    conn = get_db_connection()
    domains = [row["domain"] for row in conn.execute("SELECT domain FROM blocked_domains").fetchall()]
    conn.close()

    try:
        with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        pattern = re.compile(f"{re.escape(marker_start)}.*?{re.escape(marker_end)}\n?", re.DOTALL)
        cleaned = re.sub(pattern, "", content).rstrip()

        if domains:
            lines = ["", marker_start]
            for d in domains:
                lines.append(f"0.0.0.0 {d}")
                if not d.startswith("www."):
                    lines.append(f"0.0.0.0 www.{d}")
            lines.append(marker_end)
            new_content = cleaned + "\n" + "\n".join(lines) + "\n"
        else:
            new_content = cleaned + "\n"

        with open(hosts_path, "w", encoding="utf-8") as f:
            f.write(new_content)
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True)
    except PermissionError:
        add_log("WARN", "Jalankan terminal sebagai Administrator agar file hosts Windows bisa diubah.")
    except Exception as e:
        add_log("ERROR", f"Gagal update hosts: {e}")


def parse_dns_query_name(udp_payload):
    try:
        if len(udp_payload) < 13:
            return ""
        idx = 12
        labels = []
        while idx < len(udp_payload):
            length = udp_payload[idx]
            if length == 0:
                break
            idx += 1
            labels.append(udp_payload[idx:idx + length].decode("ascii", errors="ignore"))
            idx += length
        return ".".join(labels).lower()
    except Exception:
        return ""


def parse_tls_sni(tcp_payload):
    try:
        data = bytes(tcp_payload)
        if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
            return ""
        idx = 43
        if idx >= len(data):
            return ""
        idx += 1 + data[idx]
        if idx + 2 > len(data):
            return ""
        idx += 2 + int.from_bytes(data[idx:idx + 2], "big")
        if idx >= len(data):
            return ""
        idx += 1 + data[idx]
        if idx + 2 > len(data):
            return ""
        ext_end = idx + 2 + int.from_bytes(data[idx:idx + 2], "big")
        idx += 2
        while idx + 4 <= ext_end and idx + 4 <= len(data):
            ext_type = int.from_bytes(data[idx:idx + 2], "big")
            ext_len = int.from_bytes(data[idx + 2:idx + 4], "big")
            idx += 4
            if ext_type == 0x0000 and idx + ext_len <= len(data):
                sni_len = int.from_bytes(data[idx + 3:idx + 5], "big")
                if idx + 5 + sni_len <= len(data):
                    return data[idx + 5:idx + 5 + sni_len].decode("ascii", errors="ignore").lower()
            idx += ext_len
    except Exception:
        pass
    return ""


# ==========================================
# ENGINE INTERSEPSI PAKET (PEMISAHAN DOWNLOAD & UPLOAD)
# ==========================================
def dns_gateway_interceptor():
    if not HAS_PYDIVERT:
        return
    flt = "udp.DstPort == 53 and (ip.SrcAddr >= 192.168.0.0 and ip.SrcAddr <= 192.168.255.255)"
    try:
        with pydivert.WinDivert(flt, layer=pydivert.Layer.NETWORK) as w:
            for packet in w:
                src_ip = packet.src_addr
                client_mac = ip_to_mac.get(src_ip)
                if client_mac and packet.payload:
                    dev_info = live_devices.get(client_mac)
                    dev_name = dev_info["hostname"] if dev_info else "Perangkat Hotspot"
                    qname = parse_dns_query_name(bytes(packet.payload))
                    if qname:
                        is_blocked = any(
                            qname == dom or qname.endswith("." + dom)
                            for dom in cached_blocked_domains
                        )
                        record_site_visit(
                            src_ip, client_mac, dev_name, qname, "DNS",
                            "Blocked" if is_blocked else "Allowed"
                        )
                        if is_blocked:
                            add_log("BLOCK-DNS", f"Domain terlarang diblokir: {qname} ({src_ip})")
                            continue
                w.send(packet)
    except Exception as e:
        add_log("ERROR", f"DNS Interceptor error: {e}")


def windows_packet_engine():
    if not HAS_PYDIVERT:
        add_log("WARN", "pydivert belum terinstal. Jalankan: pip install pydivert")
        return

    threading.Thread(target=dns_gateway_interceptor, daemon=True).start()

    flt = (
        "ip and ("
        "(ip.SrcAddr >= 192.168.0.0 and ip.SrcAddr <= 192.168.255.255) or "
        "(ip.DstAddr >= 192.168.0.0 and ip.DstAddr <= 192.168.255.255)"
        ")"
    )
    try:
        with pydivert.WinDivert(flt, layer=pydivert.Layer.NETWORK_FORWARD) as w:
            add_log("INFO", "WinDivert Engine aktif (Pemisahan Bandwidth Download & Upload).")
            for packet in w:
                pkt_len = len(packet.raw)
                src_ip = packet.src_addr
                dst_ip = packet.dst_addr

                # Tentukan arah trafik: Download (dst_ip adalah klien) atau Upload (src_ip adalah klien)
                is_download = False
                client_mac = ip_to_mac.get(dst_ip)
                if client_mac:
                    is_download = True
                else:
                    client_mac = ip_to_mac.get(src_ip)

                dev_info = live_devices.get(client_mac) if client_mac else None
                dev_name = dev_info["hostname"] if dev_info else "Perangkat Hotspot"

                # 1. Downgrade QUIC (UDP 443) ke HTTPS TCP agar SNI terbaca & dapat dimoderasi
                if client_mac and packet.udp and packet.dst_port == 443:
                    continue

                # 2. Pelacakan & Moderasi HTTPS TLS SNI (TCP Port 443)
                if packet.tcp and packet.dst_port == 443 and packet.payload:
                    sni_domain = parse_tls_sni(packet.payload)
                    if sni_domain:
                        is_blocked = any(
                            sni_domain == dom or sni_domain.endswith("." + dom)
                            for dom in cached_blocked_domains
                        )
                        record_site_visit(
                            src_ip, client_mac, dev_name, sni_domain, "HTTPS (SNI)",
                            "Blocked" if is_blocked else "Allowed"
                        )
                        if is_blocked:
                            add_log("BLOCK-HTTPS", f"Koneksi HTTPS diblokir: {sni_domain} ({src_ip})")
                            continue

                if client_mac and dev_info:
                    # 3. MAC Access Control & Quota Guard
                    if not dev_info["registered"] or dev_info["status"] != "Authorized":
                        if not (packet.udp and packet.dst_port in (53, 67, 68)):
                            continue

                    # 4. Pisahkan akumulasi byte & Token Bucket Download vs Upload
                    if is_download:
                        window_down_bytes[client_mac] = window_down_bytes.get(client_mac, 0) + pkt_len
                        limit_mbps = float(dev_info.get("speed_limit", 10.0))
                        bucket_store = down_buckets
                    else:
                        window_up_bytes[client_mac] = window_up_bytes.get(client_mac, 0) + pkt_len
                        limit_mbps = float(dev_info.get("upload_limit", 5.0))
                        bucket_store = up_buckets

                    max_bytes_per_sec = (limit_mbps * 1_000_000.0) / 8.0
                    now = time.monotonic()

                    bucket = bucket_store.setdefault(client_mac, {"tokens": max_bytes_per_sec, "last": now})
                    elapsed = now - bucket["last"]
                    bucket["last"] = now
                    bucket["tokens"] = min(max_bytes_per_sec * 0.5, bucket["tokens"] + elapsed * max_bytes_per_sec)

                    if bucket["tokens"] < pkt_len:
                        wait_time = (pkt_len - bucket["tokens"]) / max_bytes_per_sec
                        if wait_time < 0.05:
                            time.sleep(wait_time)
                            bucket["tokens"] = 0.0
                            bucket["last"] = time.monotonic()
                        else:
                            continue
                    else:
                        bucket["tokens"] -= pkt_len

                w.send(packet)

    except PermissionError:
        add_log("ERROR", "Akses ditolak! Jalankan Terminal sebagai Administrator.")
    except Exception as e:
        add_log("ERROR", f"WinDivert Engine berhenti: {e}")


# ==========================================
# PEMINDAI ARP WINDOWS (SendARP)
# ==========================================
def send_arp_windows(ip_str):
    try:
        dest_ip = int.from_bytes(socket.inet_aton(ip_str), "little")
        mac_addr = (ctypes.c_ulong * 2)()
        addr_len = ctypes.c_ulong(6)
        res = ctypes.windll.iphlpapi.SendARP(dest_ip, 0, ctypes.byref(mac_addr), ctypes.byref(addr_len))
        if res == 0 and addr_len.value == 6:
            mac_bytes = bytes(mac_addr)[:6]
            return ":".join(f"{b:02x}" for b in mac_bytes)
    except Exception:
        pass
    return None


def get_windows_arp_table():
    discovered = {}
    hotspot_prefixes = ["192.168.137."]

    try:
        ip_out = subprocess.check_output(["ipconfig"], text=True, errors="ignore")
        for block in ip_out.split("\n\n"):
            if "Local Area Connection*" in block or "Wi-Fi Direct" in block:
                m = re.search(r"IPv4 Address[^\d]+(\d+\.\d+\.\d+\.)\d+", block)
                if m and m.group(1) not in hotspot_prefixes:
                    hotspot_prefixes.append(m.group(1))
    except Exception:
        pass

    candidate_ips = set()
    try:
        out = subprocess.check_output(["arp", "-a"], text=True, errors="ignore")
        for line in out.splitlines():
            for prefix in hotspot_prefixes:
                m = re.search(rf"({re.escape(prefix)}\d+)\s+([0-9a-fA-F]{{2}}(?:-[0-9a-fA-F]{{2}}){{5}})", line)
                if m:
                    ip_addr = m.group(1)
                    if not ip_addr.endswith(".1") and not ip_addr.endswith(".255"):
                        candidate_ips.add(ip_addr)
    except Exception:
        pass

    # Verifikasi aktif via SendARP hanya ke IP kandidat dulu (cepat & akurat)
    for ip_addr in candidate_ips:
        mac = send_arp_windows(ip_addr)
        if mac and mac != "00:00:00:00:00:00":
            discovered[mac] = ip_addr

    # Jika tidak ada yang terbaca dari cache ARP, scan rentang DHCP hotspot
    if not discovered:
        for prefix in hotspot_prefixes:
            for host_id in range(2, 50):
                target_ip = f"{prefix}{host_id}"
                mac = send_arp_windows(target_ip)
                if mac and mac != "00:00:00:00:00:00":
                    discovered[mac] = target_ip

    return discovered


def background_telemetry_worker():
    while True:
        try:
            refresh_policy_cache()
            found_map = get_windows_arp_table()

            conn = get_db_connection()
            total_down_kbps = 0.0
            total_up_kbps = 0.0

            with state_lock:
                db_devices = dict(cached_db_devices)

                # Bersihkan pemetaan IP lama agar tidak bentrok
                ip_to_mac.clear()
                for mac, ip in found_map.items():
                    ip_to_mac[ip] = mac

                # Hapus perangkat UNREGISTERED yang sudah tidak aktif/putus dari hotspot
                stale_macs = [
                    m for m in list(live_devices.keys())
                    if m not in found_map and m not in db_devices
                ]
                for m in stale_macs:
                    live_devices.pop(m, None)

                for mac, ip in found_map.items():
                    if mac not in live_devices:
                        live_devices[mac] = {
                            "ip": ip,
                            "mac": mac,
                            "hostname": "Perangkat Hotspot",
                            "down_kbps": 0.0,
                            "up_kbps": 0.0,
                            "used_mb": 0.0,
                            "quota_mb": 0.0,
                            "speed_limit": 1.0,
                            "upload_limit": 1.0,
                            "registered": False,
                            "online": True,
                            "status": "Unregistered (Blocked)"
                        }
                    else:
                        live_devices[mac]["ip"] = ip
                        live_devices[mac]["online"] = True

                all_macs = set(found_map.keys()) | set(db_devices.keys())
                for mac in all_macs:
                    db_info = db_devices.get(mac)
                    is_online = mac in found_map
                    dev = live_devices.setdefault(mac, {
                        "ip": found_map.get(mac, "Offline"),
                        "mac": mac,
                        "hostname": db_info["name"] if db_info else "Perangkat Hotspot",
                        "down_kbps": 0.0,
                        "up_kbps": 0.0,
                        "used_mb": db_info["used_mb"] if db_info else 0.0,
                        "quota_mb": db_info["quota_mb"] if db_info else 0.0,
                        "speed_limit": db_info["speed_limit_mbps"] if db_info else 1.0,
                        "upload_limit": db_info.get("upload_limit_mbps", 5.0) if db_info else 1.0,
                        "registered": bool(db_info),
                        "online": is_online,
                        "status": db_info["status"] if db_info else "Unregistered (Blocked)"
                    })

                    dev["online"] = is_online
                    dev["ip"] = found_map[mac] if is_online else "Offline"

                    if db_info:
                        dev["hostname"] = db_info["name"]
                        dev["registered"] = True
                        dev["speed_limit"] = db_info["speed_limit_mbps"]
                        dev["upload_limit"] = db_info.get("upload_limit_mbps", 5.0)
                        dev["quota_mb"] = db_info["quota_mb"]
                        dev["used_mb"] = db_info["used_mb"]
                        dev["status"] = db_info["status"]
                    else:
                        dev["registered"] = False
                        dev["status"] = "Unregistered (Blocked)"

                    down_bytes = window_down_bytes.pop(mac, 0)
                    up_bytes = window_up_bytes.pop(mac, 0)

                    down_kbps = (down_bytes * 8.0) / (2.0 * 1000.0)
                    up_kbps = (up_bytes * 8.0) / (2.0 * 1000.0)
                    delta_mb = (down_bytes + up_bytes) / (1024.0 * 1024.0)

                    dev["down_kbps"] = round(down_kbps, 2)
                    dev["up_kbps"] = round(up_kbps, 2)
                    total_down_kbps += down_kbps
                    total_up_kbps += up_kbps

                    if db_info and delta_mb > 0:
                        new_used = round(dev["used_mb"] + delta_mb, 3)
                        dev["used_mb"] = new_used
                        conn.execute("UPDATE devices SET used_mb = ? WHERE mac = ?", (new_used, mac))

                        if dev["quota_mb"] > 0 and new_used >= dev["quota_mb"] and dev["status"] == "Authorized":
                            dev["status"] = "Quota Exceeded"
                            conn.execute("UPDATE devices SET status = 'Quota Exceeded' WHERE mac = ?", (mac,))

                traffic_history.append({
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "down_kbps": round(total_down_kbps, 2),
                    "up_kbps": round(total_up_kbps, 2)
                })
                if len(traffic_history) > 25:
                    traffic_history.pop(0)

            conn.commit()
            conn.close()
        except Exception as e:
            add_log("ERROR", f"Worker error: {e}")

        time.sleep(2)


# ==========================================
# ROUTE FLASK & API REAL-TIME
# ==========================================
@app.route("/")
def index():
    conn = get_db_connection()
    blocked_count = conn.execute("SELECT COUNT(*) FROM blocked_domains").fetchone()[0]
    conn.close()
    return render_template(
        "dashboard.html",
        subnet=SUBNET_CIDR,
        iface=IFACE_LABEL,
        medium=active_medium,
        blocked_count=blocked_count
    )


@app.route("/devices")
def devices_page():
    return render_template(
        "devices.html",
        subnet=SUBNET_CIDR,
        iface=IFACE_LABEL,
        medium=active_medium
    )


@app.route("/moderation")
def moderation_page():
    conn = get_db_connection()
    domains = conn.execute("SELECT * FROM blocked_domains ORDER BY added_at DESC").fetchall()
    conn.close()
    return render_template(
        "moderation.html",
        subnet=SUBNET_CIDR,
        iface=IFACE_LABEL,
        medium=active_medium,
        blocked_domains=domains
    )


@app.route("/tracker")
def tracker_page():
    return render_template(
        "tracker.html",
        subnet=SUBNET_CIDR,
        iface=IFACE_LABEL,
        medium=active_medium
    )


@app.route("/api/realtime")
def api_realtime():
    with state_lock:
        devices_list = list(live_devices.values())
        history_copy = list(traffic_history)
        logs_copy = list(system_logs)
        sites_copy = list(visited_sites)

    latest = history_copy[-1] if history_copy else {"down_kbps": 0.0, "up_kbps": 0.0}
    return jsonify({
        "devices": devices_list,
        "history": history_copy,
        "logs": logs_copy,
        "visited_sites": sites_copy,
        "stats": {
            "total_devices": len(devices_list),
            "authorized": sum(1 for d in devices_list if d["status"] == "Authorized"),
            "down_kbps": latest["down_kbps"],
            "up_kbps": latest["up_kbps"]
        }
    })


@app.route("/clear_sites", methods=["POST"])
def clear_sites():
    with state_lock:
        visited_sites.clear()
    return redirect(request.referrer or url_for("index"))


@app.route("/register_mac", methods=["POST"])
def register_mac():
    mac = request.form.get("mac", "").strip().lower().replace("-", ":")
    name = request.form.get("name", "").strip()
    down_speed = float(request.form.get("speed", 10))
    up_speed = float(request.form.get("upload_speed", 5))
    quota = float(request.form.get("quota", 500))

    if not re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac):
        add_log("ERROR", f"Format MAC tidak valid: {mac}")
        return redirect(request.referrer or url_for("index"))

    conn = get_db_connection()
    conn.execute("""
        INSERT INTO devices (mac, name, speed_limit_mbps, upload_limit_mbps, quota_mb, used_mb, status)
        VALUES (?, ?, ?, ?, ?, 0.0, 'Authorized')
        ON CONFLICT(mac) DO UPDATE SET
            name=excluded.name,
            speed_limit_mbps=excluded.speed_limit_mbps,
            upload_limit_mbps=excluded.upload_limit_mbps,
            quota_mb=excluded.quota_mb,
            status='Authorized'
    """, (mac, name, down_speed, up_speed, quota))
    conn.commit()
    conn.close()

    refresh_policy_cache()
    add_log("POLICY", f"Perangkat {name} ({mac}) diizinkan: Down {down_speed} Mbps / Up {up_speed} Mbps, Kuota {quota} MB.")
    return redirect(request.referrer or url_for("index"))


@app.route("/device_action", methods=["POST"])
def device_action():
    mac = request.form.get("mac", "").strip().lower()
    action = request.form.get("action")

    conn = get_db_connection()
    if action == "toggle_block":
        row = conn.execute("SELECT status, name FROM devices WHERE mac = ?", (mac,)).fetchone()
        if row:
            new_status = "Blocked" if row["status"] == "Authorized" else "Authorized"
            conn.execute("UPDATE devices SET status = ? WHERE mac = ?", (new_status, mac))
            add_log("POLICY", f"Status {row['name']} ({mac}) diubah menjadi {new_status}.")
    elif action == "reset_quota":
        conn.execute("UPDATE devices SET used_mb = 0.0, status = 'Authorized' WHERE mac = ?", (mac,))
        with state_lock:
            if mac in live_devices:
                live_devices[mac]["used_mb"] = 0.0
                live_devices[mac]["status"] = "Authorized"
        add_log("POLICY", f"Kuota data MAC {mac} di-reset ke 0 MB.")
    elif action == "delete":
        conn.execute("DELETE FROM devices WHERE mac = ?", (mac,))
        with state_lock:
            live_devices.pop(mac, None)
        add_log("POLICY", f"Perangkat MAC {mac} dihapus.")

    conn.commit()
    conn.close()
    refresh_policy_cache()
    return redirect(request.referrer or url_for("index"))


@app.route("/block_domain", methods=["POST"])
def block_domain():
    domain = request.form.get("domain", "").strip().lower()
    domain = re.sub(r"^https?://", "", domain).split("/")[0]
    if domain:
        conn = get_db_connection()
        conn.execute(
            "INSERT OR IGNORE INTO blocked_domains (domain, added_at) VALUES (?, ?)",
            (domain, datetime.now().strftime("%Y-%m-%d %H:%M"))
        )
        conn.commit()
        conn.close()
        refresh_policy_cache()
        sync_windows_hosts()
        add_log("MODERATION", f"Domain {domain} ditambahkan ke daftar blokir.")
    return redirect(request.referrer or url_for("index"))


@app.route("/unblock_domain", methods=["POST"])
def unblock_domain():
    domain = request.form.get("domain", "").strip().lower()
    conn = get_db_connection()
    conn.execute("DELETE FROM blocked_domains WHERE domain = ?", (domain,))
    conn.commit()
    conn.close()
    refresh_policy_cache()
    sync_windows_hosts()
    add_log("MODERATION", f"Blokir domain {domain} dicabut.")
    return redirect(request.referrer or url_for("index"))


@app.route("/set_medium", methods=["POST"])
def set_medium():
    global active_medium
    choice = request.form.get("medium")
    if choice:
        active_medium = choice
        add_log("PHY", f"Profil media transmisi diubah ke: {active_medium}")
    return redirect(request.referrer or url_for("index"))


if __name__ == "__main__":
    init_db()
    refresh_policy_cache()
    sync_windows_hosts()
    threading.Thread(target=background_telemetry_worker, daemon=True).start()
    if IS_WINDOWS:
        threading.Thread(target=windows_packet_engine, daemon=True).start()
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)