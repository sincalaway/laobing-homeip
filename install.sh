#!/usr/bin/env bash
# 云上老兵 · 家宽版 一键安装器（独立实现，GPL-3.0）
#
# 一条命令安装：
#   bash <(curl -Ls https://raw.githubusercontent.com/sincalaway/laobing-homeip/main/install.sh)
# 证书三档（安装时会问一句域名，回车跳过）：
#   ①有域名：LAOBING_DOMAIN=example.com → ACME 域名证书（90天，自动续）
#   ②无域名：自动申请 Let's Encrypt IP 证书（shortlived，约6天，
#     systemd timer 每2天检查续期），面板 https://<服务器IP>:8443/ 不报不安全
#   ③申请失败（80端口被占/安全列表未放行等）→ 回退自签并明确告警
# 可选变量：
#   LAOBING_DOMAIN=example.com   绑域名走 ACME 域名证书
#   LAOBING_CERT_MODE=ip|domain|selfsigned  强制证书档位（跳过交互）
#   LAOBING_ACME_EMAIL=a@b.c     ACME 账户邮箱（可选）
#   LAOBING_ACME_WEBROOT=/path   80被占时用现有网站目录做 HTTP-01 验证
#   LAOBING_SLIM=1               系统瘦身（停 fwupd/snapd 等，省约130MB）
#   LAOBING_SWAP=1024            建 swap（MB，0=不建，缺省自动：内存<1.5G 建1G）
#   LAOBING_PANEL_PORT=8443      面板 HTTPS 端口
#   LAOBING_SRC_DIR=/path        本地源码目录（开发/离线装）
#   LAOBING_REPO=owner/repo      代码仓库（默认 sincalaway/laobing-homeip）
#   LAOBING_DRY_RUN=1            干跑：隔离目录验证，不碰系统服务/防火墙
#
# 设计纪律：不 apt upgrade、不 flush 防火墙、只开需要的端口、
# sing-box 官方下载+SHA256 校验、口令全部随机生成。
set -euo pipefail

LAOBING_VERSION="0.4.0"
SINGBOX_VERSION="1.12.12"
SINGBOX_SHA256_amd64="7c103cb2f9a7dc54cb82962043596718ed27989a478d6405f0939a9b775f889f"
SINGBOX_SHA256_arm64="fbdafe76b417ef96abea90d450859db9eb97f411abdf9be7cd7204695892c8f7"
ACME_VERSION="3.1.8"
ACME_SHA256="86aaff8ad8b4fd1c93a3fd376d2f7a90640d904fd84ccb28fdb60bdd72a1a3a7"

DRY_RUN="${LAOBING_DRY_RUN:-0}"
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1
ASSUME_YES="${LAOBING_YES:-0}"
[ "${1:-}" = "--yes" ] && ASSUME_YES=1
REPO="${LAOBING_REPO:-sincalaway/laobing-homeip}"
DOMAIN="${LAOBING_DOMAIN:-}"
PANEL_PORT="${LAOBING_PANEL_PORT:-8443}"
UI_PORT="${LAOBING_UI_PORT:-8787}"
PROXY_PORT="${LAOBING_PROXY_PORT:-8500}"
if [ "$DRY_RUN" = "1" ]; then
  HOME_DIR="${LAOBING_HOME:-/tmp/laobing-homeip-dryrun}"
else
  HOME_DIR="${LAOBING_HOME:-/opt/laobing-homeip}"
fi
DATA_DIR="$HOME_DIR/data"
APP_DIR="$HOME_DIR/app"
BIN_DIR="$HOME_DIR/bin"

say() { printf '\033[1;34m[云上老兵]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[提醒]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[失败]\033[0m %s\n' "$*" >&2; exit 1; }
run() { if [ "$DRY_RUN" = "1" ]; then say "(dry-run) $*"; else "$@"; fi; }

# ---------- 1. 系统检测 ----------
OS_ID=""; OS_LIKE=""
[ -r /etc/os-release ] && . /etc/os-release && OS_ID="${ID:-}" && OS_LIKE="${ID_LIKE:-}"
case "$OS_ID $OS_LIKE" in
  *ubuntu*|*debian*) ;;
  *) [ "$DRY_RUN" = "1" ] || die "暂只支持 Ubuntu/Debian（检测到 ${OS_ID:-未知}）" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "不支持的架构 $(uname -m)（支持 amd64/arm64）" ;;
esac
if [ "$DRY_RUN" != "1" ] && [ "$(id -u)" != "0" ]; then
  die "请用 root 运行：sudo bash install.sh"
fi
MEM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
say "系统 ${OS_ID:-?} / $ARCH / 内存 ${MEM_MB}MB，安装目录 $HOME_DIR"

# ---------- 2. 依赖（最小集，不 upgrade） ----------
if [ "$DRY_RUN" = "1" ]; then
  say "(dry-run) 跳过 apt，检查本地依赖"
  for c in python3 openssl curl tar; do command -v "$c" >/dev/null || warn "缺 $c"; done
else
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq python3 openvpn openssl ca-certificates curl tar iproute2 iptables >/dev/null
fi

mkdir -p "$APP_DIR" "$DATA_DIR" "$BIN_DIR"

# ---------- 3. 拉代码 ----------
SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo "")"
if [ -n "${LAOBING_SRC_DIR:-}" ]; then
  say "使用本地源码 $LAOBING_SRC_DIR"
  cp -a "$LAOBING_SRC_DIR"/. "$APP_DIR"/ 2>/dev/null || true
  rm -rf "$APP_DIR/.git" "$APP_DIR/__pycache__"
elif [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/vpngate_manager.py" ]; then
  say "使用脚本同目录源码"
  cp -a "$SCRIPT_DIR"/. "$APP_DIR"/ 2>/dev/null || true
  rm -rf "$APP_DIR/.git" "$APP_DIR/__pycache__"
else
  TARBALL="https://github.com/$REPO/archive/refs/heads/main.tar.gz"
  say "下载代码 $TARBALL"
  curl -fsSL "$TARBALL" | tar -xz -C "$APP_DIR" --strip-components=1
fi
[ -f "$APP_DIR/vpngate_manager.py" ] || die "源码不完整：缺 vpngate_manager.py"
# 记录当前 main commit，面板「检测更新」据此判断（失败不挡安装）
BUILD_SHA=$(curl -fsS --max-time 10 "https://api.github.com/repos/$REPO/commits/main" 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin).get('sha',''))" 2>/dev/null || echo "")
if [ -n "$BUILD_SHA" ]; then
  printf '{"commit": "%s", "channel": "main"}\n' "$BUILD_SHA" > "$DATA_DIR/laobing_build.json"
fi

# ---------- 4. sing-box 钉版官方下载 + SHA256 校验 ----------
SB_TARBALL="${LAOBING_SINGBOX_TARBALL:-}"
if [ -z "$SB_TARBALL" ]; then
  SB_TARBALL="$(mktemp -t sing-box-XXXXXX.tar.gz)"
  SB_URL="https://github.com/SagerNet/sing-box/releases/download/v$SINGBOX_VERSION/sing-box-$SINGBOX_VERSION-linux-$ARCH.tar.gz"
  say "下载 sing-box v$SINGBOX_VERSION 官方内核（$ARCH）"
  curl -fsSL -o "$SB_TARBALL" "$SB_URL"
fi
EXPECTED_VAR="SINGBOX_SHA256_$ARCH"
ACTUAL=$(sha256sum "$SB_TARBALL" | awk '{print $1}')
[ "$ACTUAL" = "${!EXPECTED_VAR}" ] || die "sing-box SHA256 校验失败（期望 ${!EXPECTED_VAR}，实际 $ACTUAL），已中止"
say "sing-box SHA256 校验通过"
tar -xzf "$SB_TARBALL" -C "$BIN_DIR" --strip-components=1 \
  "sing-box-$SINGBOX_VERSION-linux-$ARCH/sing-box" 2>/dev/null \
  || tar -xzf "$SB_TARBALL" -C "$BIN_DIR" --strip-components=1
chmod +x "$BIN_DIR/sing-box"
"$BIN_DIR/sing-box" version | head -1

# ---------- 5. 服务器公网 IP / 国家 + 随机口令 + 种子导入 ----------
PUBLIC_IP="${LAOBING_HOST:-}"
if [ -z "$PUBLIC_IP" ]; then
  PUBLIC_IP=$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || echo "")
fi
BOOT_JSON=$(python3 "$APP_DIR/scripts/laobing_bootstrap.py" \
  --data-dir "$DATA_DIR" --host "${DOMAIN:-$PUBLIC_IP}" \
  --panel-port "$UI_PORT" --proxy-port "$PROXY_PORT" \
  --country "${LAOBING_COUNTRY:-auto}" \
  --seed "$APP_DIR/seed/seed_pool.json")
say "首次引导完成"

# ---------- 6. 面板 HTTPS 证书三档 ----------
# ①域名 ACME 90天 ②无域名 LE IP证书 shortlived约6天+timer续 ③失败回退自签告警
CERT="$DATA_DIR/panel-cert.pem"; KEY="$DATA_DIR/panel-key.pem"
CERT_MODE="${LAOBING_CERT_MODE:-}"
CERT_RESULT="selfsigned"; CERT_NOTE=""
# 交互问域名：有终端、没给域名、没强制档位时问一句，回车=IP证书
if [ -z "$DOMAIN" ] && [ -z "$CERT_MODE" ] && [ "$ASSUME_YES" != "1" ] && [ -t 0 ]; then
  printf '有域名吗？填域名走90天证书；直接回车用服务器IP证书（约6天自动续）；填 none 用自签：'
  read -r _ans || _ans=""
  case "$_ans" in
    "" ) CERT_MODE="ip" ;;
    none|NONE|自签) CERT_MODE="selfsigned" ;;
    *) DOMAIN="$_ans"; CERT_MODE="domain" ;;
  esac
fi
[ -n "$DOMAIN" ] && [ -z "$CERT_MODE" ] && CERT_MODE="domain"
[ -z "$CERT_MODE" ] && CERT_MODE="ip"

port_free() { python3 -c "import socket,sys;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',int(sys.argv[1])));s.close()" "$1" 2>/dev/null; }

ACME_HOME="$DATA_DIR/acme-home"; ACME_BIN=""
ensure_acme() {
  if command -v acme.sh >/dev/null 2>&1; then ACME_BIN="$(command -v acme.sh)"; return 0; fi
  if [ -x "$HOME_DIR/acme/acme.sh" ]; then ACME_BIN="$HOME_DIR/acme/acme.sh"; return 0; fi
  local tgz; tgz="$(mktemp -t acme-XXXXXX.tar.gz)"
  say "下载 acme.sh v$ACME_VERSION 官方包"
  curl -fsSL -o "$tgz" "https://github.com/acmesh-official/acme.sh/archive/refs/tags/$ACME_VERSION.tar.gz" || return 1
  [ "$(sha256sum "$tgz" | awk '{print $1}')" = "$ACME_SHA256" ] || { warn "acme.sh SHA256 校验失败"; return 1; }
  mkdir -p "$HOME_DIR/acme"
  tar -xzf "$tgz" -C "$HOME_DIR/acme" --strip-components=1
  ACME_BIN="$HOME_DIR/acme/acme.sh"; chmod +x "$ACME_BIN"
}
acme() { "$ACME_BIN" --home "$ACME_HOME" --config-home "$ACME_HOME" "$@"; }

issue_acme() { # $1=标识(域名或IP) $2=档位 domain|ip
  local ident="$1" mode="$2" challenge=() extra=()
  if [ -n "${LAOBING_ACME_WEBROOT:-}" ]; then
    mkdir -p "$LAOBING_ACME_WEBROOT"; challenge=(-w "$LAOBING_ACME_WEBROOT")
    say "ACME 验证：webroot $LAOBING_ACME_WEBROOT（80由现有网站转发）"
  elif port_free 80; then
    [ "$DRY_RUN" = "1" ] || command -v socat >/dev/null 2>&1 || apt-get install -y -qq socat >/dev/null 2>&1 || true
    challenge=(--standalone); say "ACME 验证：HTTP-01 standalone（80端口）"
  elif port_free 443; then
    [ "$DRY_RUN" = "1" ] || command -v socat >/dev/null 2>&1 || apt-get install -y -qq socat >/dev/null 2>&1 || true
    challenge=(--alpn); say "80被占，ACME 验证改走 TLS-ALPN-01（443端口）"
  else
    warn "80/443 端口都被占且未给 LAOBING_ACME_WEBROOT，无法做 ACME 验证"
    return 1
  fi
  [ "${LAOBING_ACME_FORCE_FAIL:-0}" = "1" ] && { warn "（模拟）ACME 验证失败：80端口未放行"; return 1; }
  [ "$mode" = "ip" ] && extra=(--certificate-profile shortlived --days 3)
  [ "${LAOBING_ACME_STAGING:-0}" = "1" ] && extra+=(--staging)
  [ -n "${LAOBING_ACME_EMAIL:-}" ] && acme --register-account -m "$LAOBING_ACME_EMAIL" --server letsencrypt >/dev/null 2>&1 || true
  if [ "$DRY_RUN" = "1" ]; then
    say "(dry-run) acme.sh --issue --server letsencrypt -d $ident ${challenge[*]} ${extra[*]} --keylength ec-384"
    return 0
  fi
  # acme.sh 返回 2 = RENEW_SKIP（证书未到期跳过续期，重装同域名必现），
  # 不是失败：已有证书照样 install-cert。误判失败会回退自签覆盖好证书，
  # 订阅 pin/insecure 与服务端证书对不上，TLS 三协议全 -1。
  acme --issue --server letsencrypt -d "$ident" "${challenge[@]}" "${extra[@]}" --keylength ec-384
  _acme_rc=$?
  if [ "$_acme_rc" != "0" ] && [ "$_acme_rc" != "2" ]; then return 1; fi
  acme --install-cert -d "$ident" --ecc --fullchain-file "$CERT" --key-file "$KEY" \
    --reloadcmd "systemctl restart laobing-tls laobing-singbox 2>/dev/null || true" || return 1
  chmod 600 "$KEY"
}

ACME_OK=0
if [ "$CERT_MODE" = "domain" ] || [ "$CERT_MODE" = "ip" ]; then
  IDENT="$DOMAIN"; [ "$CERT_MODE" = "ip" ] && IDENT="$PUBLIC_IP"
  if [ -z "$IDENT" ]; then
    warn "拿不到公网IP，IP证书无法申请"
  elif ensure_acme; then
    if [ "$CERT_MODE" = "domain" ]; then
      say "证书①域名档：为 $DOMAIN 申请 ACME 证书（90天，自动续）"
    else
      say "证书②IP档：为服务器IP $PUBLIC_IP 申请 Let's Encrypt IP 证书（shortlived 约6天，timer每2天检查续期）"
    fi
    if issue_acme "$IDENT" "$CERT_MODE"; then
      ACME_OK=1; CERT_RESULT="$CERT_MODE"
      say "正规证书已签发，面板打开不再报不安全"
    else
      warn "证书申请失败（常见原因：80端口被占/云安全列表未放行80/域名未解析到本机），回退自签"
    fi
  else
    warn "acme.sh 准备失败，回退自签"
  fi
fi
if [ "$ACME_OK" != "1" ]; then
  SAN="IP:${PUBLIC_IP:-127.0.0.1},DNS:localhost"
  [ -n "$DOMAIN" ] && SAN="DNS:$DOMAIN,$SAN"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$KEY" -out "$CERT" -days 3650 \
    -subj "/CN=${DOMAIN:-laobing-homeip}" -addext "subjectAltName=$SAN" 2>/dev/null
  chmod 600 "$KEY"
  CERT_RESULT="selfsigned"
  CERT_NOTE="自签证书：浏览器会提示不安全，点继续即可；放行80端口后重跑安装可换正规IP/域名证书"
  warn "证书③自签档：$CERT_NOTE"
fi
# 证书状态落盘，面板/摘要可读
python3 - "$DATA_DIR/cert_status.json" "$CERT_RESULT" "${DOMAIN:-$PUBLIC_IP}" "$CERT" "$CERT_NOTE" <<'CERTPY' || true
import json, subprocess, sys
path, mode, host, cert, note = sys.argv[1:6]
exp = ""
try:
    exp = subprocess.check_output(["openssl","x509","-in",cert,"-noout","-enddate"],text=True,stderr=subprocess.DEVNULL).strip().split("=",1)[1]
except Exception:
    pass
json.dump({"mode":mode,"host":host,"expires":exp,"note":note}, open(path,"w"), ensure_ascii=False)
CERTPY
# 证书档位写入 sing-box 设置并重生成配置：正规档订阅省略 insecure
# （带 insecure=1 的 Hy2 链接会被新版 Xray 拒绝，v2rayN 延迟 -1），
# 自签档带 pinSHA256 指纹。必须在服务启动前完成。
PYTHONPATH="$APP_DIR" python3 - "$DATA_DIR" <<'TLSPY' || warn "TLS 设置对账失败，面板首次打开时会自动对账"
import sys
from pathlib import Path
import laobing_features as lb
d = Path(sys.argv[1])
s = lb.load_settings(d)
lb.save_settings(d, s)
print("  TLS对账  :", s.get("tls_host"), "insecure=" + str(s.get("tls_insecure")),
      "pin=" + ("有" if s.get("tls_pin_sha256") else "无"))
TLSPY

# ---------- 7. systemd 服务 ----------
UNIT_DIR="/etc/systemd/system"
[ "$DRY_RUN" = "1" ] && UNIT_DIR="$HOME_DIR/systemd" && mkdir -p "$UNIT_DIR"
cat > "$UNIT_DIR/laobing-panel.service" <<EOF
[Unit]
Description=云上老兵 · 家宽版 面板
After=network-online.target
[Service]
WorkingDirectory=$APP_DIR
Environment=VPNGATE_DATA_DIR=$DATA_DIR
Environment=UI_HOST=127.0.0.1
Environment=UI_TRUST_LOOPBACK_PROXY=1
Environment=UI_PORT=$UI_PORT
Environment=LOCAL_PROXY_PORT=$PROXY_PORT
Environment=MALLOC_ARENA_MAX=2
Environment=MALLOC_TRIM_THRESHOLD_=65536
Environment=PYTHONMALLOC=malloc
ExecStart=/usr/bin/python3 $APP_DIR/vpngate_manager.py
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
cat > "$UNIT_DIR/laobing-singbox.service" <<EOF
[Unit]
Description=云上老兵 · 家宽版 五协议节点 (sing-box)
After=laobing-panel.service
[Service]
Environment=GOMEMLIMIT=64MiB
ExecStart=$BIN_DIR/sing-box run -c $DATA_DIR/sing-box.json
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
cat > "$UNIT_DIR/laobing-tls.service" <<EOF
[Unit]
Description=云上老兵 · 家宽版 面板 HTTPS 入口
After=laobing-panel.service
[Service]
ExecStart=/usr/bin/python3 $APP_DIR/laobing_tls_proxy.py --listen $PANEL_PORT --target 127.0.0.1:$UI_PORT --cert $CERT --key $KEY
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
if [ "$ACME_OK" = "1" ]; then
  cat > "$UNIT_DIR/laobing-cert-renew.service" <<EOF
[Unit]
Description=云上老兵 · 家宽版 证书续期检查
After=network-online.target
[Service]
Type=oneshot
ExecStart=$ACME_BIN --cron --home $ACME_HOME --config-home $ACME_HOME
EOF
  cat > "$UNIT_DIR/laobing-cert-renew.timer" <<EOF
[Unit]
Description=云上老兵 · 家宽版 证书续期定时器（每2天检查，IP证书约6天有效期提前续）
[Timer]
OnBootSec=30min
OnUnitActiveSec=2d
Persistent=true
[Install]
WantedBy=timers.target
EOF
  say "证书自动续期 timer 已装（每2天检查，续后自动重启面板入口）"
fi
if [ "$DRY_RUN" = "1" ]; then
  say "(dry-run) systemd 单元已生成到 $UNIT_DIR，未注册"
else
  systemctl daemon-reload
  systemctl enable laobing-panel laobing-tls laobing-singbox
  # 必须 restart 不能只 enable --now：重装时服务已在跑，--now 不重启，
  # sing-box 还 presenting 旧证书/旧配置，订阅却按新证书生成，
  # Hy2/TUIC/AnyTLS 三协议 TLS 校验全失败（延迟全 -1）。
  systemctl restart laobing-panel laobing-singbox laobing-tls
  [ "$ACME_OK" = "1" ] && systemctl enable --now laobing-cert-renew.timer || true
fi

# ---------- 8. 防火墙：只开需要的端口，绝不 flush ----------
PORTS_TCP="80 $PANEL_PORT 21001 21002 21005 21006"  # 80=ACME证书验证/续期
PORTS_UDP="21003 21004"
if [ "$DRY_RUN" = "1" ]; then
  say "(dry-run) 将放行 TCP $PORTS_TCP / UDP $PORTS_UDP（不 flush 现有规则）"
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  for p in $PORTS_TCP; do ufw allow "$p/tcp" comment laobing-homeip >/dev/null; done
  for p in $PORTS_UDP; do ufw allow "$p/udp" comment laobing-homeip >/dev/null; done
  say "ufw 已放行所需端口"
else
  for p in $PORTS_TCP; do
    iptables -C INPUT -p tcp --dport "$p" -m comment --comment laobing-homeip -j ACCEPT 2>/dev/null \
      || iptables -I INPUT -p tcp --dport "$p" -m comment --comment laobing-homeip -j ACCEPT
  done
  for p in $PORTS_UDP; do
    iptables -C INPUT -p udp --dport "$p" -m comment --comment laobing-homeip -j ACCEPT 2>/dev/null \
      || iptables -I INPUT -p udp --dport "$p" -m comment --comment laobing-homeip -j ACCEPT
  done
  say "iptables 已放行所需端口（云厂商还需在控制台安全列表放行同样端口）"
fi

# ---------- 9. 可选：系统瘦身 + swap ----------
if [ "${LAOBING_SLIM:-0}" = "1" ]; then
  if [ "$ASSUME_YES" = "1" ] || { printf '停用 fwupd/snapd/multipathd/iscsid/udisks2/ModemManager 省约130MB？[y/N] '; read -r a; [ "$a" = "y" ]; }; then
    run systemctl disable --now fwupd snapd multipathd iscsid udisks2 ModemManager 2>/dev/null || true
    say "系统瘦身完成（Oracle 云代理组未动）"
  fi
fi
SWAP_MB="${LAOBING_SWAP:-}"
[ -z "$SWAP_MB" ] && { [ "$MEM_MB" -lt 1536 ] && SWAP_MB=1024 || SWAP_MB=0; }
if [ "$SWAP_MB" != "0" ] && [ ! -f /swapfile-laobing ]; then
  if [ "$DRY_RUN" = "1" ]; then
    say "(dry-run) 将建 ${SWAP_MB}MB swap + swappiness=10"
  else
    fallocate -l "${SWAP_MB}M" /swapfile-laobing && chmod 600 /swapfile-laobing
    mkswap /swapfile-laobing >/dev/null && swapon /swapfile-laobing
    grep -q swapfile-laobing /etc/fstab || echo "/swapfile-laobing none swap sw 0 0" >> /etc/fstab
    echo "vm.swappiness=10" > /etc/sysctl.d/99-laobing.conf && sysctl -q vm.swappiness=10
    say "swap ${SWAP_MB}MB 已建（峰值保险）"
  fi
fi


# ---------- 9.5 SOCKS5 入站自检（21006 生成保留，不进订阅） ----------
if [ "$DRY_RUN" != "1" ]; then
  if python3 - "$DATA_DIR/laobing_settings.json" <<'PYEOF'
import json, socket, sys, time
s = json.load(open(sys.argv[1]))
port = int(s.get("ports", {}).get("socks", 21006))
u = str(s.get("socks_username", "laobing")).encode()
p = str(s.get("socks_password", "")).encode()
for _ in range(10):
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=3)
        break
    except OSError:
        time.sleep(1)
else:
    sys.exit(1)
c.sendall(b"\x05\x01\x02")
assert c.recv(2) == b"\x05\x02"
c.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
assert c.recv(2) == b"\x01\x00"
c.close()
PYEOF
  then say "SOCKS5 入站自检通过（21006 生成保留，不进订阅）"
  else warn "SOCKS5 入站自检未通过：查 systemctl status laobing-singbox 与 21006 监听"
  fi
fi

# ---------- 10. 完成摘要 ----------
PANEL_HOST="${DOMAIN:-$PUBLIC_IP}"
echo
say "安装完成（v$LAOBING_VERSION）"
python3 - "$BOOT_JSON" "$PANEL_HOST" "$PANEL_PORT" <<'PYEOF'
import json, sys
b = json.loads(sys.argv[1]); host, port = sys.argv[2], sys.argv[3]
print(f"  面板地址 : https://{host}:{port}/{b.get('secret_path','')}/")
print(f"  面板账号 : {b.get('username','')}")
if b.get("password"):
    print(f"  面板密码 : {b['password']}  （只显示这一次，请保存）")
print(f"  服务器国家: {b.get('server_country') or '未检测到'}（默认优先本国节点，面板代理设置可改）")
if b.get("seed"):
    s = b["seed"]
    print(f"  种子池   : 总池 {s['total']} / {s['countries']} 国（后台懒探测验证中）")
print("  订阅     : 登录面板后在「订阅」区复制/扫码（本地生成，不走第三方）")
print("  节点     : Hysteria2 直连极速，其余四协议走家宽住宅 IP")
PYEOF
case "$CERT_RESULT" in
  domain) say "证书：域名 ACME（90天，timer自动续）" ;;
  ip) say "证书：IP 正规证书（约6天，timer每2天检查自动续，勿关80端口）" ;;
  *) warn "证书：自签（浏览器提示不安全点继续；放行80后重跑可换正规证书）" ;;
esac
warn "云厂商控制台安全列表记得放行 TCP $PORTS_TCP / UDP $PORTS_UDP"
[ "$DRY_RUN" = "1" ] && say "dry-run 结束：未改系统服务/防火墙，产物在 $HOME_DIR"
