#!/usr/bin/env bash
# 云上老兵 · 家宽版 干净卸载
#   bash uninstall.sh            交互确认，数据保留可选
#   LAOBING_PURGE=1 bash uninstall.sh   连数据一起删
#   LAOBING_DRY_RUN=1 ...        只打印将执行的动作
set -euo pipefail
HOME_DIR="${LAOBING_HOME:-/opt/laobing-homeip}"
DRY_RUN="${LAOBING_DRY_RUN:-0}"
say() { printf '[卸载] %s\n' "$*"; }
run() { if [ "$DRY_RUN" = "1" ]; then say "(dry-run) $*"; else "$@" || true; fi; }

[ "$DRY_RUN" = "1" ] || [ "$(id -u)" = "0" ] || { echo "请用 root 运行"; exit 1; }

run systemctl disable --now laobing-cert-renew.timer
run rm -f /etc/systemd/system/laobing-cert-renew.timer /etc/systemd/system/laobing-cert-renew.service
for svc in laobing-singbox laobing-tls laobing-panel; do
  run systemctl disable --now "$svc"
  run rm -f "/etc/systemd/system/$svc.service"
done
run systemctl daemon-reload

# 还原防火墙：只删带 laobing-homeip 注释的规则，不 flush
if [ "$DRY_RUN" = "1" ]; then
  say "(dry-run) 删除 iptables/ufw 中 laobing-homeip 端口规则"
else
  if command -v ufw >/dev/null 2>&1; then
    for p in 80 8443 21001 21002 21005 21006; do ufw delete allow "$p/tcp" >/dev/null 2>&1 || true; done
    for p in 443 21003 21004 21006; do ufw delete allow "$p/udp" >/dev/null 2>&1 || true; done
  fi
  while iptables -D INPUT -m comment --comment laobing-homeip -j ACCEPT 2>/dev/null; do :; done || true
fi

# swap 还原
if [ -f /swapfile-laobing ]; then
  run swapoff /swapfile-laobing
  run rm -f /swapfile-laobing /etc/sysctl.d/99-laobing.conf
  [ "$DRY_RUN" = "1" ] || sed -i '/swapfile-laobing/d' /etc/fstab
fi

if [ "${LAOBING_PURGE:-0}" = "1" ]; then
  run rm -rf "$HOME_DIR"
  say "已删除 $HOME_DIR（含数据）"
else
  run rm -rf "$HOME_DIR/app" "$HOME_DIR/bin"
  say "已删程序，数据保留在 $HOME_DIR/data（重装可恢复；彻底删加 LAOBING_PURGE=1）"
fi
say "卸载完成。系统瘦身停用的服务如需恢复：systemctl enable --now fwupd snapd multipathd"
