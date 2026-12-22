"""云上老兵 · 家宽版新增功能层（独立实现，GPL-3.0）。

合并进上游面板的功能：五协议管理、订阅/二维码、出口状态卡、
kill-switch 明示、系统状态、节点池三档数字、首发阵容、代理设置页。
只借鉴同类产品的功能思路，代码与文案全部自写。
"""
import base64
import ctypes
import hashlib
import json
import os
import re
import secrets
import subprocess
import threading
import time
from pathlib import Path

import laobing_singbox as sg

_lock = threading.RLock()
SETTINGS_NAME = "laobing_settings.json"


def malloc_trim():
    """扫描/解析大 CSV 后把堆还给系统，小内存机器关键。"""
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception:
        pass


def default_proxy_settings():
    return {
        # 代理设置页（借鉴同类产品功能面，改进：随机密码、住宅默认、
        # 回退明示告警、合理默认阈值）
        "proxy_port": 8500,
        "allowlist": ["127.0.0.1/32"],
        "socks_username": "laobing",
        "socks_password": secrets.token_urlsafe(18),  # 安装时随机，非公开默认值
        "routing_mode": "auto",  # auto/fixed_ip/fixed_region/favorites
        "protocol_filter": ["openvpn"],
        "latency_max_ms": 300,
        "speed_min_mbps": 5,
        "ip_type_pref": "residential",  # residential/any/datacenter
        "residential_fallback_warn": True,  # 回退机房时面板明示，不静默
        "mode": "auto",  # auto/manual
        "country_blacklist": [],  # 国家代码黑名单，选节点/阵容时排除
        "preferred_region": "",  # 优先地区国家代码（fixed_region 时生效）
    }


def load_settings(data_dir: Path):
    f = data_dir / SETTINGS_NAME
    with _lock:
        if f.exists():
            try:
                s = json.loads(f.read_text())
                s.setdefault("proxy", default_proxy_settings())
                for k, v in default_proxy_settings().items():
                    s["proxy"].setdefault(k, v)
                dirty = False
                if not s.get("reality_private_key"):
                    priv, pub = sg._x25519_keypair()
                    s["reality_private_key"], s["reality_public_key"] = priv, pub
                    dirty = True
                if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}",
                                    str(s.get("subscription_token") or "")):
                    # 订阅短链 /s/<token>：随机 token 即访问凭据，可在面板重置
                    s["subscription_token"] = secrets.token_hex(16)
                    dirty = True
                # 协议迁移：补齐字段。SOCKS5 入站保留生成（手动可用），
                # 只是不进订阅链接/短链/Clash，面板协议列表也不展示。
                for k, _n, dflt_exit, dflt_port in sg.PROTOCOLS:
                    for field, val in (("exits", dflt_exit), ("ports", dflt_port),
                                       ("enabled", True)):
                        s.setdefault(field, {})
                        if k not in s[field]:
                            s[field][k] = val; dirty = True
                if not s.get("socks_username"):
                    s["socks_username"] = "laobing"; dirty = True
                if not str(s.get("socks_password") or "").isalnum():
                    s["socks_password"] = sg.alnum_password(); dirty = True
                if reconcile_tls(data_dir, s):
                    dirty = True
                reconcile_host_firewall(s)
                if dirty:
                    save_settings(data_dir, s)
                return s
            except Exception:
                pass
        s = sg.default_settings(os.environ.get("LAOBING_HOST", "YOUR_SERVER_IP"))
        s["subscription_token"] = secrets.token_hex(16)
        # 家宽出站默认指向本机代理口，凭据与代理设置页一致
        s["proxy"] = default_proxy_settings()
        s["home_socks"] = {"server": "127.0.0.1",
                           "port": s["proxy"]["proxy_port"],
                           "username": s["proxy"]["socks_username"],
                           "password": s["proxy"]["socks_password"]}
        save_settings(data_dir, s)
        return s


def _cert_pin_sha256(cert_path):
    """证书 DER 的 SHA256 指纹（64 位小写 hex，Xray pinSHA256 格式）。"""
    try:
        pem = Path(cert_path).read_text()
        # fullchain 只取第一张（叶子）证书
        m = re.search(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)"
                      r"-----END CERTIFICATE-----", pem)
        der = base64.b64decode(re.sub(r"\s", "", m.group(1)))
        return hashlib.sha256(der).hexdigest()
    except Exception:
        return ""


def _cert_covers_host(cert_path, host):
    """正规档校验：证书未过期且 SAN 覆盖 host（域名或 IP）。

    cert_status.json 说 domain/ip 但实际证书对不上（重装时 acme 跳过
    续期被误判失败、自签覆盖了面板证书等）时，若仍省略 insecure，
    Hy2/TUIC/AnyTLS 三协议会一起 TLS 校验失败（延迟全 -1）。
    校验不过就降级自签语义（insecure+pinSHA256），保证能连。"""
    try:
        out = subprocess.run(
            ["openssl", "x509", "-in", str(cert_path), "-noout",
             "-enddate", "-ext", "subjectAltName"],
            capture_output=True, text=True, timeout=10)
        text = out.stdout + out.stderr
        if out.returncode != 0:
            return False
        import datetime
        m = re.search(r"notAfter=(.+)", text)
        if m:
            exp = datetime.datetime.strptime(
                m.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
            if exp < datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None):
                return False
        sans = re.findall(r"(?:DNS|IP Address):([^,\s]+)", text)
        host_l = str(host).lower()
        for san in sans:
            san_l = san.lower()
            if san_l == host_l:
                return True
            if san_l.startswith("*.") and host_l.endswith(san_l[1:]) \
                    and host_l.count(".") == san_l.count("."):
                return True
        return False
    except Exception:
        return False


def reconcile_tls(data_dir: Path, s):
    """证书档位与订阅 TLS 参数对账（自愈）。

    历史 bug：安装器签了正规域名/IP 证书只给面板入口用，从未写入
    sing-box 设置，订阅默认 tls_insecure=True + sni=apple.com，
    Hy2 链接带 insecure=1 被新版 Xray 拒绝，v2rayN 延迟 -1，
    而 TUIC/AnyTLS 走 sing-box 内核不受影响。
    规则：已有人工配置的正规证书（tls_insecure=False 且证书文件在）
    不覆盖；否则按 cert_status.json 档位采用面板证书：
    domain/ip 正规档省略 insecure；selfsigned 档带 pinSHA256 指纹。
    返回是否有改动。"""
    cert = Path(data_dir) / "panel-cert.pem"
    key = Path(data_dir) / "panel-key.pem"
    ext_cert, ext_key = s.get("tls_cert_path"), s.get("tls_key_path")
    panel_cert_selected = False
    if ext_cert and ext_key:
        try:
            panel_cert_selected = (
                Path(ext_cert).resolve() == cert.resolve()
                and Path(ext_key).resolve() == key.resolve()
            )
        except (OSError, RuntimeError):
            panel_cert_selected = False
    if (ext_cert and ext_key and Path(ext_cert).exists()
            and Path(ext_key).exists() and not s.get("tls_insecure", True)
            and s.get("tls_sni") and not panel_cert_selected):
        return False  # 人工正规证书配置（如中转机域名证书），不覆盖
    if not (cert.exists() and key.exists()):
        return False
    try:
        status = json.loads((Path(data_dir) / "cert_status.json").read_text())
    except Exception:
        status = {}
    mode = str(status.get("mode") or "")
    host = str(status.get("host") or s.get("host") or "")
    if mode not in ("domain", "ip", "selfsigned") or not host:
        return False
    # 正规档必须证书真的覆盖 host 且未过期，否则降级自签语义，
    # 绝不让订阅省略 insecure 却对着一张对不上的证书校验。
    proper = mode in ("domain", "ip") and _cert_covers_host(cert, host)
    new = {"tls_cert_path": str(cert), "tls_key_path": str(key),
           "tls_host": host, "tls_sni": host,
           "tls_insecure": not proper,
           "tls_pin_sha256": "" if proper else _cert_pin_sha256(cert)}
    changed = any(s.get(k) != v for k, v in new.items())
    if changed:
        s.update(new)
    return changed


def ensure_cert(data_dir: Path, s):
    """Hy2/TUIC/AnyTLS 需要 TLS 证书：有域名正规证书优先用它
    （tls_cert_path/tls_key_path，订阅不带 insecure），缺失时自签。"""
    ext_cert, ext_key = s.get("tls_cert_path"), s.get("tls_key_path")
    if ext_cert and ext_key and Path(ext_cert).exists() and Path(ext_key).exists():
        s["cert_path"], s["key_path"] = ext_cert, ext_key
        return
    cert = data_dir / "cert.pem"
    key = data_dir / "key.pem"
    s["cert_path"], s["key_path"] = str(cert), str(key)
    if cert.exists() and key.exists():
        return
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec",
             "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "3650",
             "-subj", "/CN=laobing-homeip"],
            capture_output=True, timeout=20, check=True)
        key.chmod(0o600)
    except Exception:
        pass


_restart_timer = None


def _schedule_singbox_restart():
    """sing-box.json 变了就重启服务加载新配置/新证书。

    历史 bug：重装/对账后只重写了配置文件，`systemctl enable --now`
    不重启已运行的 sing-box，服务端还 presenting 旧自签证书，
    订阅却已按正规证书省略 insecure，Hy2/TUIC/AnyTLS 全 -1。
    只在 systemd 单元存在且服务 active 时重启（安装器首装/干跑/
    本地测试不触发），1 秒防抖合并连续保存。"""
    global _restart_timer
    if os.environ.get("LAOBING_NO_SERVICE_RESTART") == "1":
        return
    if not Path("/etc/systemd/system/laobing-singbox.service").exists():
        return
    def _do():
        try:
            r = subprocess.run(["systemctl", "is-active", "laobing-singbox"],
                               capture_output=True, text=True, timeout=10)
            if r.stdout.strip() == "active":
                subprocess.run(["systemctl", "restart", "laobing-singbox"],
                               capture_output=True, timeout=30)
        except Exception:
            pass
    with _lock:
        if _restart_timer is not None:
            _restart_timer.cancel()
        _restart_timer = threading.Timer(1.0, _do)
        _restart_timer.daemon = True
        _restart_timer.start()


def save_settings(data_dir: Path, s):
    with _lock:
        data_dir.mkdir(parents=True, exist_ok=True)
        # 先对账+定证书再落盘，cert_path/tls_* 与 sing-box.json 一致，
        # 不留「设置文件是旧证书、配置文件是新证书」的半截状态。
        _tls_keys = ("tls_host", "tls_sni", "tls_insecure",
                     "tls_pin_sha256", "tls_cert_path")
        try:
            _disk = json.loads((data_dir / SETTINGS_NAME).read_text())
        except Exception:
            _disk = {}
        _tls_before = tuple(_disk.get(k) for k in _tls_keys)
        reconcile_tls(data_dir, s)
        _tls_changed = bool(_disk) and \
            tuple(s.get(k) for k in _tls_keys) != _tls_before
        ensure_cert(data_dir, s)
        f = data_dir / SETTINGS_NAME
        f.write_text(json.dumps(s, ensure_ascii=False, indent=2))
        try:
            f.chmod(0o600)
        except OSError:
            pass
        cfg = sg.build_config(s)
        cfg_text = json.dumps(cfg, ensure_ascii=False, indent=2)
        cfg_file = data_dir / "sing-box.json"
        old_text = cfg_file.read_text() if cfg_file.exists() else ""
        if cfg_text != old_text:
            cfg_file.write_text(cfg_text)
        # 配置文本没变但证书指纹/档位变了（同路径换证），进程内存里
        # 还是旧证书，同样必须重启，否则订阅 pin 与服务端证书对不上。
        if cfg_text != old_text or _tls_changed:
            _schedule_singbox_restart()
    return s


def toggle_exit(data_dir: Path, proto: str):
    s = load_settings(data_dir)
    if proto in s["exits"]:
        s["exits"][proto] = "home" if s["exits"][proto] == "direct" else "direct"
        save_settings(data_dir, s)
    return s


_UDP_PROTOS = {"hy2", "tuic"}
_fw_reconciled = False


def _open_host_firewall(proto: str, port: int):
    """给协议新端口开本机防火墙（与 install.sh 同口径，只加不 flush）。

    改端口只改 sing-box 配置不够：Oracle 等镜像本机 iptables 有 REJECT
    兜底，安装时只放行了默认端口，新端口不补开会被本机拦下——云控制台
    放行了也通不了。ufw 启用走 ufw，否则 iptables 插入 ACCEPT。
    best-effort：失败不抛错（云安全列表仍需用户在云控制台放行）。
    """
    if os.environ.get("LAOBING_NO_FIREWALL") == "1":
        return
    transports = ["udp"] if proto in _UDP_PROTOS else ["tcp"]
    if proto == "socks":
        transports = ["tcp", "udp"]
    try:
        ufw = subprocess.run(["ufw", "status"], capture_output=True,
                             text=True, timeout=3)
        ufw_active = "Status: active" in (ufw.stdout or "")
    except Exception:
        ufw_active = False
    for tr in transports:
        try:
            if ufw_active:
                subprocess.run(["ufw", "allow", f"{port}/{tr}",
                                "comment", "laobing-homeip"],
                               capture_output=True, timeout=5)
            else:
                rule = ["INPUT", "-p", tr, "--dport", str(port),
                        "-m", "comment", "--comment", "laobing-homeip",
                        "-j", "ACCEPT"]
                chk = subprocess.run(["iptables", "-C"] + rule,
                                     capture_output=True, timeout=5)
                if chk.returncode != 0:
                    subprocess.run(["iptables", "-I"] + rule,
                                   capture_output=True, timeout=5)
        except Exception:
            pass


def reconcile_host_firewall(s):
    """面板进程首次加载设置时，把当前全部协议端口补开本机防火墙。

    iptables 规则重启即失（install.sh 同样不落盘），改过端口的机器
    重启后面板一启动就补回，不用用户再 SSH 手开。每进程只跑一次。
    """
    global _fw_reconciled
    if _fw_reconciled:
        return
    _fw_reconciled = True
    for proto, port in (s.get("ports") or {}).items():
        try:
            _open_host_firewall(proto, int(port))
        except Exception:
            pass


def set_protocol_port(data_dir: Path, proto: str, port):
    """改协议入站端口（如 Hy2 UDP 被运营商 QoS 时改 443）。

    保存即重生成 sing-box 配置并重启、订阅链接同步新端口，本机防火墙
    自动补开新端口；云安全列表的新端口放行仍需用户在云控制台完成。
    443 只允许 UDP 协议（Hy2/TUIC），不抢网站 TCP 443。
    """
    s = load_settings(data_dir)
    if proto not in s["ports"]:
        raise ValueError("未知协议")
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ValueError("端口必须是数字")
    if not (1 <= port <= 65535):
        raise ValueError("端口范围 1-65535")
    if port < 1024 and not (proto in ("hy2", "tuic") and port == 443):
        raise ValueError("1024 以下只允许 Hy2/TUIC 用 UDP 443")
    reserved = {80, 8443, 8500, 8787}
    if port in reserved:
        raise ValueError(f"端口 {port} 与面板/证书/本地代理冲突")
    for k, p in s["ports"].items():
        if k != proto and int(p) == port:
            raise ValueError(f"端口 {port} 已被 {k} 占用")
    s["ports"][proto] = port
    save_settings(data_dir, s)
    _open_host_firewall(proto, port)
    return s


def update_proxy_settings(data_dir: Path, payload: dict):
    s = load_settings(data_dir)
    p = s["proxy"]
    if "proxy_port" in payload:
        port = int(payload["proxy_port"])
        if not (1024 <= port <= 65535):
            raise ValueError("代理端口范围 1024-65535")
        p["proxy_port"] = port
    if "allowlist" in payload:
        raw = payload["allowlist"]
        if isinstance(raw, str):
            raw = [x.strip() for x in raw.replace(",", "\n").splitlines() if x.strip()]
        p["allowlist"] = [str(x)[:64] for x in raw][:32]
    if payload.get("socks_username"):
        p["socks_username"] = str(payload["socks_username"])[:64]
    if payload.get("socks_password"):
        p["socks_password"] = str(payload["socks_password"])[:128]
    if payload.get("regen_password"):
        p["socks_password"] = secrets.token_urlsafe(18)
    for key, allowed in {
        "routing_mode": {"auto", "fixed_ip", "fixed_region", "favorites"},
        "ip_type_pref": {"residential", "any", "datacenter"},
        "mode": {"auto", "manual"},
    }.items():
        if payload.get(key) in allowed:
            p[key] = payload[key]
    if "protocol_filter" in payload and isinstance(payload["protocol_filter"], list):
        p["protocol_filter"] = [str(x)[:32] for x in payload["protocol_filter"]][:8]
    if "latency_max_ms" in payload:
        p["latency_max_ms"] = max(50, min(5000, int(payload["latency_max_ms"])))
    if "speed_min_mbps" in payload:
        p["speed_min_mbps"] = max(0, min(1000, float(payload["speed_min_mbps"])))
    if "residential_fallback_warn" in payload:
        p["residential_fallback_warn"] = bool(payload["residential_fallback_warn"])
    if "country_blacklist" in payload:
        raw = payload["country_blacklist"]
        if isinstance(raw, str):
            raw = re.split(r"[,\s]+", raw)
        codes = []
        for x in raw if isinstance(raw, list) else []:
            c = str(x).strip().upper()
            if re.fullmatch(r"[A-Z]{2}", c) and c not in codes:
                codes.append(c)
        p["country_blacklist"] = codes[:64]
    if "preferred_region" in payload:
        c = str(payload["preferred_region"] or "").strip().upper()
        p["preferred_region"] = c if re.fullmatch(r"[A-Z]{2}", c) else ""
    # 同步家宽出站凭据/端口
    s["home_socks"] = {"server": "127.0.0.1", "port": p["proxy_port"],
                       "username": p["socks_username"],
                       "password": p["socks_password"]}
    save_settings(data_dir, s)
    return s


SERVER_INFO_NAME = "server_info.json"
_SERVER_TTL = 24 * 3600  # 服务器信息缓存 24h，不每次刷新都查
_server_refreshing = False


def _fetch_server_info():
    """直连检测本机公网 IP + 地理/ISP（面板进程走默认路由，
    不经家宽隧道，测到的是服务器本身）。失败返回 None。"""
    import ipaddress
    import urllib.request
    sources = (
        # ip-api 无 IP 参数即查调用方，lang=zh-CN 给中文地名
        ("http://ip-api.com/json/?lang=zh-CN&fields=status,query,country,"
         "countryCode,regionName,city,isp,org,as,hosting,proxy,mobile",
         lambda d: {"ip": d.get("query"), "country": d.get("country"),
                    "country_code": d.get("countryCode"),
                    "region": d.get("regionName"), "city": d.get("city"),
                    "isp": d.get("isp"), "org": d.get("org"),
                    "asn": d.get("as"), "hosting": d.get("hosting"),
                    "proxy": d.get("proxy"), "mobile": d.get("mobile")}
         if d.get("status") == "success" else None),
        ("https://ipapi.co/json/",
         lambda d: {"ip": d.get("ip"), "country": d.get("country_name"),
                    "country_code": d.get("country_code"),
                    "region": d.get("region"), "city": d.get("city"),
                    "isp": d.get("org"), "org": d.get("org"),
                    "asn": d.get("asn"), "hosting": None,
                    "proxy": None, "mobile": None}),
    )
    for url, parse in sources:
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "laobing-homeip"})
            with urllib.request.urlopen(req, timeout=5) as r:
                info = parse(json.loads(r.read().decode()))
            ip = ipaddress.ip_address(str((info or {}).get("ip") or ""))
            if not ip.is_global:
                continue
            info["ip"] = str(ip)
            info["country_code"] = str(
                info.get("country_code") or "").upper()
            # 机房判定：hosting 标记优先，缺失时按运营商名粗判
            if info.get("hosting") is None:
                blob = f"{info.get('isp')} {info.get('org')}".lower()
                info["hosting"] = any(k in blob for k in (
                    "oracle", "amazon", "google", "microsoft", "azure",
                    "cloud", "hosting", "datacenter", "data center",
                    "vultr", "linode", "digitalocean", "hetzner", "ovh"))
            info["checked_at"] = int(time.time())
            return info
        except Exception:
            continue
    return None


def server_info(data_dir: Path, fallback_host=""):
    """服务器信息（公网 IP/地区/ISP/机房判定），与家宽出口严格区分。

    缓存落盘 data/server_info.json，24h 内直接用；过期/缺失时后台
    线程刷新，本次先返回旧缓存或占位，绝不阻塞面板、不报错。"""
    global _server_refreshing
    f = Path(data_dir) / SERVER_INFO_NAME
    cached = None
    try:
        cached = json.loads(f.read_text())
    except Exception:
        cached = None
    fresh = bool(cached and time.time() - cached.get("checked_at", 0)
                 < _SERVER_TTL)
    if not fresh and not _server_refreshing:
        _server_refreshing = True

        def _refresh():
            global _server_refreshing
            try:
                info = _fetch_server_info()
                if info:
                    Path(data_dir).mkdir(parents=True, exist_ok=True)
                    f.write_text(json.dumps(info, ensure_ascii=False))
            except Exception:
                pass
            finally:
                _server_refreshing = False

        threading.Thread(target=_refresh, daemon=True,
                         name="laobing-server-info").start()
    if cached:
        return cached
    # 尚无缓存：用设置里的 host（安装时写入的公网 IP/域名）占位
    return {"ip": fallback_host or "", "country": "", "country_code": "",
            "region": "", "city": "", "isp": "", "org": "", "asn": "",
            "hosting": None, "checked_at": 0, "pending": True}


def system_status():
    mem = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = line.partition(":")
            mem[k] = int(v.split()[0]) // 1024
    except Exception:
        pass
    st = os.statvfs("/")
    rss = 0
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1]) // 1024
    except Exception:
        pass
    return {"mem_total_mb": mem.get("MemTotal", 0),
            "mem_avail_mb": mem.get("MemAvailable", 0),
            "swap_total_mb": mem.get("SwapTotal", 0),
            "swap_free_mb": mem.get("SwapFree", 0),
            "load": [round(x, 2) for x in os.getloadavg()],
            "disk_total_gb": st.f_blocks * st.f_frsize // 2**30,
            "disk_free_gb": st.f_bavail * st.f_frsize // 2**30,
            "panel_rss_mb": rss, "cpus": os.cpu_count()}


_seed_cache = {"stamp": None, "stats": None, "countries": None,
               "index": None, "country_code": "", "country_nodes": None,
               "bundled_checked": None}
_seed_write_lock = threading.Lock()


def _seed_pool_path(data_dir):
    return Path(data_dir) / "seed_pool.json.gz"


def _bundled_seed_path():
    """app 目录随包分发的种子快照（一键更新 tarball / 安装包内）。"""
    override = os.environ.get("LAOBING_BUNDLED_SEED", "")
    if override:
        return Path(override)
    return Path(__file__).resolve().parent / "seed" / "seed_pool.json"


def ensure_bundled_seed_merged(data_dir, bundled=None) -> int:
    """随包种子自愈合并：面板每次启动后首次统计时检查。

    一键更新的 worker 是旧版代码拷贝：种子合并若只写在新版 worker
    里，更新那一次根本不会执行（东京机更新后仍停在旧池 5,598
    即此因），且已是最新版时无从再触发。所以合并必须由新版
    面板自己补做：随包种子 hash 与 data 里标记不一致就合并一次
    并写标记，保留本机积累与探测状态。返回合并后总端点数，
    无需合并/失败返回 0。"""
    if not data_dir:
        return 0
    bundled = Path(bundled) if bundled else _bundled_seed_path()
    try:
        st = bundled.stat()
    except OSError:
        return 0
    checked = (str(data_dir), str(bundled), st.st_mtime_ns, st.st_size)
    if _seed_cache.get("bundled_checked") == checked:
        return 0
    try:
        digest = hashlib.sha256(bundled.read_bytes()).hexdigest()
        marker_path = Path(data_dir) / "bundled_seed.json"
        try:
            marker = json.loads(marker_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            marker = {}
        if marker.get("sha256") == digest:
            _seed_cache["bundled_checked"] = checked
            return 0
        import laobing_seed as seed
        dest = _seed_pool_path(data_dir)
        with _seed_write_lock:
            # 锁内复查标记，防并发统计重复合并
            try:
                marker = json.loads(marker_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                marker = {}
            if marker.get("sha256") == digest:
                _seed_cache["bundled_checked"] = checked
                return 0
            incoming = seed.load_pool(bundled)
            local = seed.load_pool(dest) if dest.is_file() else []
            merged = seed.merge_pool(local, incoming)
            tmp = dest.with_suffix(".gz.tmp")
            seed.save_pool(merged, tmp)
            os.replace(tmp, dest)
            marker_path.write_text(json.dumps(
                {"sha256": digest, "size": st.st_size,
                 "total": len(merged), "merged_at": int(time.time())}),
                encoding="utf-8")
            _seed_cache.update(stamp=None, stats=None, countries=None,
                               index=None, country_code="",
                               country_nodes=None,
                               bundled_checked=checked)
            return len(merged)
    except Exception:
        return 0


def _endpoint_key(ip, port, proto):
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = None
    return (str(ip or ""), port, str(proto or "udp").lower())


def _seed_aggregates(data_dir):
    """种子历史池动态统计 + 按国家计数。

    文件按 mtime_ns+size 缓存；seen_last_24h/recent24 不缓存结果，
    每次按当前时间与 last_seen 重算，避免面板长驻后数字写死。
    index 只留端点键->last_seen 与集合，供概览与本机实时节点去重合并，
    整池载入后立即释放，护小内存。"""
    ensure_bundled_seed_merged(data_dir)
    p = _seed_pool_path(data_dir)
    try:
        st = p.stat()
        stamp = (st.st_mtime_ns, st.st_size)
    except OSError:
        return None, None
    if _seed_cache["stats"] is not None and _seed_cache["stamp"] == stamp:
        return _dynamic_seed_stats(), _dynamic_seed_countries()
    try:
        import laobing_seed as seed
        pool = seed.load_pool(p)
        stats = seed.pool_stats(pool)
        by_country = {}
        index = {"last_seen": {}, "ips": set(), "countries": set(),
                 "residential_keys": set()}
        for n in pool:
            key = _endpoint_key(n.get("ip"), n.get("port"), n.get("proto"))
            last_seen = int(n.get("last_seen") or 0)
            if key[0]:
                index["last_seen"][key] = max(
                    last_seen, index["last_seen"].get(key, 0))
                index["ips"].add(key[0])
                if n.get("ip_type") == "residential":
                    index["residential_keys"].add(key)
            code = str(n.get("country") or "").strip().upper()
            if not re.fullmatch(r"[A-Z]{2}", code):
                continue
            index["countries"].add(code)
            item = by_country.setdefault(
                code, {"code": code, "count": 0, "recent24": 0,
                       "residential": 0, "_last_seen": []})
            item["count"] += 1
            item["_last_seen"].append(last_seen)
            if n.get("ip_type") == "residential":
                item["residential"] += 1
        countries = sorted(by_country.values(),
                           key=lambda x: (-x["count"], x["code"]))
        del pool
    except Exception:
        return None, None
    _seed_cache.update(stamp=stamp, stats=stats, countries=countries,
                       index=index, country_code="", country_nodes=None)
    malloc_trim()
    return _dynamic_seed_stats(), _dynamic_seed_countries()


def _dynamic_seed_stats(now=None):
    stats = dict(_seed_cache["stats"] or {})
    if not stats:
        return None
    now = int(now or time.time())
    last_seen = (_seed_cache["index"] or {}).get("last_seen", {})
    stats["seen_last_24h"] = sum(
        1 for ts in last_seen.values() if now - ts < 86400)
    stats["seen_last_7d"] = sum(
        1 for ts in last_seen.values() if now - ts < 7 * 86400)
    return stats


def _dynamic_seed_countries(now=None):
    now = int(now or time.time())
    out = []
    for item in _seed_cache["countries"] or []:
        row = {k: v for k, v in item.items() if not k.startswith("_")}
        row["recent24"] = sum(
            1 for ts in item.get("_last_seen", []) if now - ts < 86400)
        out.append(row)
    return out


def _seed_stats(data_dir):
    return _seed_aggregates(data_dir)[0]


def seed_countries(data_dir):
    """历史池各国端点数，供国家筛选列出实时源没有的国家。"""
    return _seed_aggregates(data_dir)[1] or []


def seed_country_nodes(data_dir, code, limit=300):
    """按国家懒加载历史节点：只载该国、只缓存最近选的一国。

    排序：近 24 小时见过优先 → 住宅优先 → 最近见过 → 分数高，
    探测队列直接按此序取前 N，活节点概率最高。"""
    code = str(code or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return []
    p = _seed_pool_path(data_dir)
    try:
        st = p.stat()
        stamp = (st.st_mtime_ns, st.st_size)
    except OSError:
        return []
    if (_seed_cache["country_nodes"] is not None
            and _seed_cache["stamp"] == stamp
            and _seed_cache["country_code"] == code):
        return list(_seed_cache["country_nodes"][:limit])
    # 先刷新聚合缓存的 stamp/index，避免旧 stamp 误判
    _seed_aggregates(data_dir)
    try:
        import laobing_seed as seed
        pool = seed.load_pool(p)
    except Exception:
        return []
    now = int(time.time())
    rows = [n for n in pool
            if str(n.get("country") or "").strip().upper() == code
            and n.get("ip") and n.get("port")]
    del pool
    rows.sort(key=lambda n: (
        0 if now - int(n.get("last_seen") or 0) < 86400 else 1,
        0 if n.get("ip_type") == "residential" else 1,
        -int(n.get("last_seen") or 0),
        -int(n.get("score") or 0)))
    rows = rows[:max(limit, 300)]
    _seed_cache.update(stamp=stamp, country_code=code, country_nodes=rows)
    malloc_trim()
    return list(rows[:limit])


def record_live_nodes(data_dir, nodes, now=None):
    """本机每轮实时拉到的节点回写历史池：更新 last_seen、积累新端点。

    这样概览总池/近24h 是本机持续积累的动态数，不停在安装快照。
    原子替换，失败不挡节点维护主流程，返回合并后总端点数。"""
    if not data_dir or not nodes:
        return 0
    now = int(now or time.time())
    rows = []
    for n in nodes:
        if n.get("source") == "history":
            continue
        ip = str(n.get("ip") or n.get("remote_host") or "")
        code = str(n.get("country_short") or "").strip().upper()
        if not ip or not re.fullmatch(r"[A-Z]{2}", code):
            continue
        rows.append({
            "host": n.get("host_name", ""), "ip": ip, "country": code,
            "country_long": n.get("country_long") or code,
            "score": int(n.get("score") or 0),
            "ping": int(n.get("ping") or 0),
            "speed": int(n.get("speed") or 0),
            "sessions": int(n.get("sessions") or 0),
            "port": n.get("remote_port") or n.get("port"),
            "proto": str(n.get("proto") or "udp").lower(),
            "ip_type": n.get("ip_type") or "unknown",
            "first_seen": now, "last_seen": now, "seen_count": 1,
            "probe_state": "seed", "probe_failures": 0,
        })
    if not rows:
        return 0
    dest = _seed_pool_path(data_dir)
    try:
        import laobing_seed as seed
        with _seed_write_lock:
            local = seed.load_pool(dest) if dest.is_file() else []
            merged = seed.merge_pool(local, rows)
            tmp = dest.with_suffix(".gz.tmp")
            seed.save_pool(merged, tmp)
            os.replace(tmp, dest)
            _seed_cache.update(stamp=None, stats=None, countries=None,
                               index=None, country_code="",
                               country_nodes=None)
            return len(merged)
    except Exception:
        return 0


def pool_tiers(nodes, data_dir=None, now=None):
    """节点池三档数字：总池 / 住宅预判定 / 当前可用。

    总池 = 历史池与本机实时节点按 ip:port:proto 去重合并；
    近24h = 合并后 last_seen 在 24 小时内的端点（实时节点按
    fetched_at/last_seen 计）。当前可用 = 本机真实隧道验证通过。"""
    now = int(now or time.time())
    live_countries = {str(n.get("country_short") or "").strip().upper()
                      for n in nodes
                      if re.fullmatch(r"[A-Z]{2}", str(
                          n.get("country_short") or "").strip().upper())}
    residential = sum(1 for n in nodes
                      if str(n.get("ip_type", "")).lower() in
                      ("residential", "住宅", "mobile", "移动"))
    available = sum(1 for n in nodes
                    if n.get("probe_status") == "available")
    seed_stats = _seed_stats(data_dir) if data_dir else None
    if seed_stats:
        index = _seed_cache.get("index") or {}
        seed_last = index.get("last_seen", {})
        seed_ips = set(index.get("ips", set()))
        seed_countries = set(index.get("countries", set()))
        residential_keys = set(index.get("residential_keys", set()))
        total = seed_stats["total"]
        servers = seed_stats["servers"]
        countries = seed_stats["countries"]
        residential_classified = seed_stats["residential_classified"]
        seen_keys = {k for k, ts in seed_last.items()
                     if now - ts < 86400}
        for n in nodes:
            if n.get("source") == "history":
                continue
            key = _endpoint_key(n.get("ip") or n.get("remote_host"),
                                n.get("remote_port") or n.get("port"),
                                n.get("proto"))
            if not key[0]:
                continue
            fetched = int(n.get("last_seen") or n.get("fetched_at")
                          or now)
            if key not in seed_last:
                total += 1
                if key[0] not in seed_ips:
                    servers += 1
                    seed_ips.add(key[0])
                code = str(n.get("country_short") or "").strip().upper()
                if re.fullmatch(r"[A-Z]{2}", code) \
                        and code not in seed_countries:
                    countries += 1
                    seed_countries.add(code)
                if str(n.get("ip_type", "")).lower() in (
                        "residential", "住宅") \
                        and key not in residential_keys:
                    residential_classified += 1
                    residential_keys.add(key)
            if now - fetched < 86400:
                seen_keys.add(key)
        return {"total": total, "servers": servers,
                "countries": countries,
                "residential_classified": residential_classified,
                "verified_residential": residential,
                "available": available,
                "seen_last_24h": len(seen_keys),
                "live_total": len(nodes)}
    return {"total": len(nodes), "servers": len(nodes),
            "countries": len(live_countries),
            "residential_classified": residential,
            "verified_residential": residential, "available": available,
            "seen_last_24h": len(nodes), "live_total": len(nodes)}


def _node_score(n, active_country="", active_isp="", preferred_region=""):
    score = 0
    # 优选国（默认服务器所在国）同国优先，权重最高：替补不是故意
    # 不同国别，本国无合格节点才邻国兜底并打「国家不同」标签。
    code = str(n.get("country_short") or "").upper()
    if preferred_region and code == preferred_region:
        score += 200
    if n.get("probe_status") == "available":
        score += 100
    if str(n.get("ip_type", "")).lower() in ("residential", "住宅"):
        score += 50
    lat = n.get("latency_ms") or n.get("ping_ms") or 9999
    try:
        score += max(0, 40 - int(lat) // 10)
    except Exception:
        pass
    if active_country and code == str(active_country).upper():
        score += 30
    if active_isp and n.get("isp") == active_isp:
        score += 20
    return score


def purity(info):
    """IP 纯净度（本机评估）0-100，口径透明、扣分项可展开。

    基于已有 IP 富集字段（ip_type / is_proxy / is_hosting / is_mobile /
    ASN / 置信度）自研加权，不抓第三方纯净度站数据、不冒充其分数。
    无富集结果时返回未测（score=None），绝不编造。
    只对出口/阵容/可用节点计算，富集本身有缓存与限速，不测全池。"""
    info = info or {}
    ip_type = str(info.get("ip_type") or "").lower()
    is_proxy = info.get("is_proxy")
    is_hosting = info.get("is_hosting")
    is_mobile = info.get("is_mobile")
    if not ip_type and is_proxy is None and is_hosting is None \
            and is_mobile is None:
        return {"score": None, "level": "未测", "parts": [],
                "note": "尚无 IP 富集结果，未测不编造"}
    score = 100
    parts = []

    def add(label, delta, note=""):
        nonlocal score
        score += delta
        parts.append({"label": label, "delta": delta, "note": note})

    if is_hosting or ip_type in ("hosting", "datacenter", "机房"):
        add("机房 IP", -45, "hosting 标记，平台风控最敏感")
    elif ip_type in ("residential", "住宅"):
        add("住宅宽带", 0, "家庭宽带 ASN，非机房段")
    if is_proxy or ip_type in ("proxy", "代理"):
        add("代理标记", -35, "公开代理/VPN 标记命中")
    else:
        add("无代理标记", 0, "proxy 标记未命中")
    if is_mobile or ip_type in ("mobile", "移动"):
        add("移动网络", -10, "移动网多为 CGNAT 共享出口")
    if ip_type in ("unknown", "未知", ""):
        add("类型未确认", -15, "住宅/机房未能确认")
    conf = str(info.get("ip_type_confidence") or "").lower()
    if conf == "low":
        add("判定置信度低", -10, "多源结果不一致或数据不足")
    elif conf == "medium":
        add("判定置信度中", -5, "单一来源或 ASN 类别推断")
    asn = str(info.get("asn") or "").strip()
    if asn:
        add("ASN 明确", 0, asn[:48])
    else:
        add("ASN 缺失", -5, "归属网络不明")
    score = max(0, min(100, score))
    level = ("极纯净" if score >= 85 else "纯净" if score >= 70
             else "一般" if score >= 50 else "风险")
    return {"score": score, "level": level, "parts": parts,
            "note": "纯净度（本机评估）：基于住宅/机房、代理标记、"
                    "移动网络、ASN 与判定置信度加权，非第三方分数"}


def standby(nodes, state, blacklist=(), preferred_region=""):
    """首发阵容：首发 + 替补 + 预备队，异国打标签。

    组队以优选国（默认服务器所在国）为准同国优先，不跟随首发国别
    漂移；country_diff = 与优选国不同（无优选时与首发不同）。"""
    preferred_region = str(preferred_region or "").strip().upper()
    active_id = state.get("active_openvpn_node_id") or ""
    active = next((n for n in nodes if n.get("id") == active_id), None)
    ac = str((active or {}).get("country_short") or "").upper()
    ai = (active or {}).get("isp") or ""
    ref = preferred_region or ac
    blocked = {str(c).upper() for c in blacklist}
    ranked = sorted((n for n in nodes if n.get("id") != active_id
                     and str(n.get("country_short") or "").upper() not in blocked),
                    key=lambda n: _node_score(n, ac, ai, preferred_region),
                    reverse=True)

    def brief(n, tier):
        if not n:
            return None
        country = n.get("country") or n.get("country_code") or ""
        return {"tier": tier, "id": n.get("id", ""),
                "country": n.get("country_long") or n.get("country") or country,
                "country_code": str(n.get("country_short") or "").upper(),
                "ip": n.get("ip") or n.get("remote_host") or "",
                "isp": n.get("isp", ""),
                "ip_type": n.get("ip_type", ""),
                "latency_ms": n.get("latency_ms") or n.get("ping_ms"),
                "availability": n.get("availability", ""),
                "country_diff": bool(ref and str(n.get("country_short") or "").upper()
                                     and str(n.get("country_short") or "").upper() != ref),
                "probe_status": n.get("probe_status", ""),
                "purity": purity(n),
                "speed": speed_tier(n)}

    return {"main": brief(active, "首发"),
            "cold": brief(ranked[0] if ranked else None, "替补"),
            "pre_cold": [brief(n, "预备队") for n in ranked[1:6]]}


MANUAL_PROTOCOLS = {"openvpn", "ssl-vpn", "sstp", "l2tp-ipsec"}


def manual_nodes(data_dir: Path):
    return load_settings(data_dir).get("manual_nodes", [])


def add_manual_node(data_dir: Path, payload: dict):
    proto = str(payload.get("proto") or "openvpn").strip().lower()
    host = str(payload.get("host") or "").strip()[:253]
    if proto not in MANUAL_PROTOCOLS:
        raise ValueError("协议不支持")
    if not host or not re.fullmatch(r"[A-Za-z0-9._:\[\]-]+", host):
        raise ValueError("域名或 IP 无效")
    port = int(payload.get("port") or 1194)
    if not (1 <= port <= 65535):
        raise ValueError("端口范围 1-65535")
    code = str(payload.get("country_code") or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        code = ""
    s = load_settings(data_dir)
    nodes = s.setdefault("manual_nodes", [])
    node = {"id": "manual_" + secrets.token_hex(4), "proto": proto,
            "host": host, "port": port, "country_code": code,
            "remark": str(payload.get("remark") or "")[:64],
            "probe_status": "not_checked", "added_at": int(time.time())}
    nodes.append(node)
    s["manual_nodes"] = nodes[-64:]  # 上限，防膨胀
    save_settings(data_dir, s)
    return node


def delete_manual_node(data_dir: Path, node_id: str):
    s = load_settings(data_dir)
    s["manual_nodes"] = [n for n in s.get("manual_nodes", [])
                         if n.get("id") != node_id]
    save_settings(data_dir, s)
    return s["manual_nodes"]


def speed_tier(node):
    """速度三档：实测(<24h) / 旧值(>=24h) / 公布(VPNGate 标称)。"""
    measured = node.get("measured_speed_mbps")
    if measured:
        age_h = max(0.0, (time.time() - float(node.get("measured_at") or 0)) / 3600)
        tier = "实测" if age_h < 24 else "旧值"
        return {"mbps": round(float(measured), 1), "tier": tier,
                "age_hours": round(age_h, 1)}
    declared = float(node.get("speed") or 0) / 1e6
    if declared > 0:
        return {"mbps": round(declared, 1), "tier": "公布", "age_hours": None}
    return {"mbps": None, "tier": "未测", "age_hours": None}


AVAIL_NAME = "laobing_availability.json"
_avail_last = {}


def _load_avail(data_dir: Path):
    f = data_dir / AVAIL_NAME
    try:
        return json.loads(f.read_text()) if f.exists() else {}
    except Exception:
        return {}


def record_availability(data_dir: Path, code: str, ok: bool, hour=None):
    """按节点当地小时记录通过样本（同国同小时去重，保留聚合计数）。"""
    code = str(code or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return
    hour = time.localtime().tm_hour if hour is None else int(hour) % 24
    key = (code, time.strftime("%Y%m%d"), hour)
    if _avail_last.get(code) == key:
        return
    _avail_last[code] = key
    with _lock:
        data = _load_avail(data_dir)
        e = data.setdefault(code, {"pass": [0] * 24, "total": [0] * 24,
                                   "days": []})
        e["total"][hour] += 1
        if ok:
            e["pass"][hour] += 1
        day = time.strftime("%Y-%m-%d")
        if day not in e["days"]:
            e["days"] = (e["days"] + [day])[-14:]
        # 只保留最近有样本的 80 国，控体积/内存
        if len(data) > 80:
            for k in list(data)[:len(data) - 80]:
                data.pop(k, None)
        data_dir.mkdir(parents=True, exist_ok=True)
        (data_dir / AVAIL_NAME).write_text(json.dumps(data))


def heatmap(data_dir: Path, code: str):
    code = str(code or "").strip().upper()
    e = _load_avail(data_dir).get(code) or {}
    total = e.get("total") or [0] * 24
    passed = e.get("pass") or [0] * 24
    cells = [{"hour": h, "pass": passed[h], "total": total[h],
              "rate": round(passed[h] / total[h], 2) if total[h] else None}
             for h in range(24)]
    samples = sum(total)
    return {"country_code": code, "cells": cells, "samples": samples,
            "days": len(e.get("days") or []),
            "pass_rate": round(sum(passed) / samples, 2) if samples else None,
            "note": "样本来自首发/替补/预备队/手动检测的隧道结论，端口通不算；未测时段为灰色。"}


def status_payload(data_dir: Path, nodes, state):
    s = load_settings(data_dir)
    exit_info = state.get("exit_ip_info") or {}
    residential = str(exit_info.get("ip_type", "")).lower() in (
        "residential", "住宅", "mobile", "移动")
    fallback_warn = bool(
        s["proxy"].get("residential_fallback_warn")
        and s["proxy"].get("ip_type_pref") == "residential"
        and state.get("proxy_ok") and exit_info and not residential)
    active = next((n for n in nodes
                   if n.get("id") == state.get("active_openvpn_node_id")), None)
    # 出口兜底：隧道已连但出口探针/富集未回时，用当前节点 IP+富集数据
    # 显示并标注来源，绝不出现「已连接却显示未连接」。
    proxy_ip = str(state.get("proxy_ip") or "").strip()
    if proxy_ip == "-":
        proxy_ip = ""
    connected = bool(state.get("proxy_ok") or state.get("tunnel_ready")
                     or (active and proxy_ip))
    verified = bool(state.get("proxy_ok") and proxy_ip)
    exit_ip = proxy_ip or ((active or {}).get("ip", "") if connected else "")
    # exit_ip_info 实际字段为 location="Japan · Nara · Nara-shi"、owner=ISP，
    # 与旧 country/city/isp 并存兼容。
    loc_parts = [p.strip() for p in
                 str(exit_info.get("location") or "").split("·") if p.strip()]
    # 节点 country 为中文名（日本），location 为英文（Japan），优先中文
    exit_country = ((active or {}).get("country")
                    or exit_info.get("country")
                    or (loc_parts[0] if loc_parts else ""))
    exit_city = (exit_info.get("city")
                 or (loc_parts[-1] if len(loc_parts) > 1 else ""))
    exit_isp = (exit_info.get("isp") or exit_info.get("owner")
                or (active or {}).get("isp", ""))
    # ASN + 所属运营商：验真证据等级高于纯净度分数，出口卡必须直接可见
    exit_asn = str(exit_info.get("asn") or (active or {}).get("asn") or "")
    exit_org = (exit_info.get("owner") or exit_info.get("as_name")
                or (active or {}).get("as_name")
                or (active or {}).get("owner") or exit_isp)
    exit_type = (exit_info.get("ip_type")
                 or (active or {}).get("ip_type", ""))
    web_ms = state.get("proxy_latency_ms") or None
    exit_code = str(exit_info.get("country_code")
                    or exit_info.get("geo_country_short")
                    or (active or {}).get("country_short") or "").upper()
    if exit_code:
        record_availability(data_dir, exit_code, bool(state.get("proxy_ok")))
    countries = {}
    for n in nodes:
        code = str(n.get("country_short") or "").upper()
        if re.fullmatch(r"[A-Z]{2}", code):
            e = countries.setdefault(code, {"code": code,
                                            "name": n.get("country") or code,
                                            "count": 0})
            e["count"] += 1
    return {
        "brand": "云上老兵 · 家宽版",
        "countries": sorted(countries.values(), key=lambda x: -x["count"]),
        "manual_nodes": s.get("manual_nodes", []),
        "kill_switch": True,
        "fallback_warning": fallback_warn,
        "exit": {"ip": exit_ip,
                 "country": exit_country,
                 "country_code": exit_code,
                 "city": exit_city,
                 "isp": exit_isp,
                 "asn": exit_asn,
                 "org": exit_org,
                 "ip_type": exit_type,
                 "latency_ms": web_ms,
                 # 延时三分离：网页=经代理打开网页总耗时；隧道=隧道内建连往返；
                 # 端口=服务器到节点端口往返。三者口径不同，不可混比。
                 "latencies": {
                     "web_ms": web_ms,
                     "tunnel_ms": state.get("tunnel_latency_ms") or None,
                     "port_ms": (active or {}).get("latency_ms") or None},
                 "speed": speed_tier(active or {}),
                 "purity": purity(exit_info or active or {}),
                 "ok": verified,
                 "connected": connected,
                 # verified=出口探针实测；node=节点 IP 兜底，出口检测中
                 "source": "verified" if verified else
                           ("node" if exit_ip else "")},
        # 服务器本身信息（状态条右侧），与上方家宽出口不是一回事
        "server": server_info(data_dir, s.get("host", "")),
        "pool": pool_tiers(nodes, data_dir),
        "standby": standby(nodes, state, s["proxy"].get("country_blacklist", []),
                           s["proxy"].get("preferred_region", "")),
        "system": system_status(),
        "protocols": [{"key": k, "name": name, "exit": s["exits"][k],
                       "port": s["ports"][k], "enabled": s["enabled"][k],
                       "node_name": sg.node_name(k, s)}
                      for k, name, _, _ in sg.PROTOCOLS if k != "socks"],
        "proxy_settings": {**s["proxy"],
                           "socks_password_set": bool(s["proxy"].get("socks_password"))},
        "subscription_base64": sg.subscription_base64(s),
        "socks_link": sg.socks_link(s),
        "subscription_path": f"/s/{s['subscription_token']}",
    }


def _app_node_brief(n, active_id=""):
    p = purity(n)
    return {"id": n.get("id", ""),
            "country": n.get("country") or n.get("country_long") or "",
            "country_code": str(n.get("country_short") or "").upper(),
            "ip": n.get("ip") or n.get("remote_host") or "",
            "isp": n.get("isp", ""), "ip_type": n.get("ip_type", ""),
            "latency_ms": n.get("latency_ms") or n.get("ping_ms"),
            "probe_status": n.get("probe_status", ""),
            "active": bool(active_id and n.get("id") == active_id),
            "purity": {"score": p["score"], "level": p["level"]},
            "speed": speed_tier(n)}


def app_exit_payload(data_dir: Path, nodes, state):
    """App 出口节点区数据：当前首发 + 按国家分组 + 可切换节点。

    只列 probe_status=available 的节点（connect_node 同口径，列出来
    就必须能切）；每国最优必入列，其余按阵容评分补满 80 台。"""
    s = load_settings(data_dir)
    blacklist = {str(c).upper()
                 for c in s["proxy"].get("country_blacklist", [])}
    preferred = s["proxy"].get("preferred_region", "")
    active_id = state.get("active_openvpn_node_id") or ""
    active = next((n for n in nodes if n.get("id") == active_id), None)
    avail = [n for n in nodes if n.get("probe_status") == "available"
             and str(n.get("country_short") or "").upper() not in blacklist]
    ranked = sorted(avail, key=lambda n: _node_score(
        n, str((active or {}).get("country_short") or "").upper(),
        (active or {}).get("isp") or "", preferred), reverse=True)
    countries = {}
    for n in nodes:
        code = str(n.get("country_short") or "").upper()
        if not re.fullmatch(r"[A-Z]{2}", code) or code in blacklist:
            continue
        e = countries.setdefault(code, {"code": code,
                                        "name": n.get("country") or code,
                                        "total": 0, "available": 0})
        e["total"] += 1
        if n.get("probe_status") == "available":
            e["available"] += 1
    picked, seen_country = [], set()
    for n in ranked:  # 每国最优先入列，App 按国家一键换才有落点
        code = str(n.get("country_short") or "").upper()
        if code not in seen_country:
            seen_country.add(code)
            picked.append(n)
    for n in ranked:
        if len(picked) >= 80:
            break
        if n not in picked:
            picked.append(n)
    proxy_ip = str(state.get("proxy_ip") or "").strip()
    current = _app_node_brief(active, active_id) if active else None
    if current is not None:
        current["exit_ip"] = proxy_ip if proxy_ip != "-" else current["ip"]
        current["exit_verified"] = bool(state.get("proxy_ok") and proxy_ip
                                        and proxy_ip != "-")
    return {"ok": True, "current": current,
            "preferred_region": preferred,
            "countries": sorted(
                (c for c in countries.values() if c["available"]),
                key=lambda x: -x["available"]),
            "nodes": [_app_node_brief(n, active_id) for n in picked]}


def pick_country_node(nodes, state, country_code, blacklist=()):
    """按国家一键换：该国可用节点里评分最高者，避开当前首发。"""
    code = str(country_code or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return None
    if code in {str(c).upper() for c in blacklist}:
        return None
    active_id = state.get("active_openvpn_node_id") or ""
    cands = [n for n in nodes if n.get("probe_status") == "available"
             and str(n.get("country_short") or "").upper() == code]
    if not cands:
        return None
    cands.sort(key=lambda n: _node_score(n, code, "", code), reverse=True)
    for n in cands:
        if n.get("id") != active_id:
            return n
    return cands[0]


def rotate_subscription_token(data_dir: Path):
    """重置订阅短链 token，旧链接立即失效。"""
    s = load_settings(data_dir)
    s["subscription_token"] = secrets.token_hex(16)
    save_settings(data_dir, s)
    return s["subscription_token"]


def qr_svg(text):
    import io
    import segno
    buf = io.BytesIO()
    segno.make(text, error="m").save(buf, kind="svg", scale=4, border=1,
                                     dark="#0b2545")
    return buf.getvalue().decode()
