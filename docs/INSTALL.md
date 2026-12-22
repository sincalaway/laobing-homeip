# 安装与验收

## 一条命令安装

```bash
bash <(curl -Ls https://raw.githubusercontent.com/sincalaway/laobing-homeip/main/install.sh)
```

安装时会问一句域名（回车跳过），证书三档：
①填域名→ACME 域名证书 90 天自动续；
②回车→Let's Encrypt IP 证书（shortlived 约 6 天，timer 每 2 天检查续期，
面板 https://<服务器IP>:8443/ 不报不安全，需 80 端口可达做 HTTP-01）；
③申请失败→回退自签并告警（cert_status.json 落盘）。
可选：`LAOBING_DOMAIN=域名`、`LAOBING_CERT_MODE=ip|domain|selfsigned`、
`LAOBING_ACME_WEBROOT=目录`（80 被占时转发 challenge）、`LAOBING_SLIM=1`（系统瘦身）、
`LAOBING_SWAP=1024`、`LAOBING_PANEL_PORT=8443`。

装完打印：面板 HTTPS 地址（随机路径）+ 随机账号密码（只显示一次）、
服务器国家（默认优先本国节点）、种子池三档数字、订阅入口说明。
云厂商安全列表需放行 TCP 80（证书验证/续期）/8443/21001/21002/21005、UDP 443/21004（Hy2 默认 UDP 443，云控制台务必放行）。

## 干跑验证（已做，中转机隔离）

`LAOBING_DRY_RUN=1 LAOBING_SRC_DIR=<源码> bash install.sh --dry-run`
验证：语法、依赖检测、sing-box 官方下载+SHA256（amd64/arm64 双校验值
已实测填入）、随机口令、种子导入、systemd 单元生成、证书生成。
不碰现网服务/防火墙。

## 真装验收清单（干净小鸡，待用户提供）

- [ ] 全新 Ubuntu 24.04 E2.1.Micro（952MB）一条命令装完，计时
- [ ] 面板 HTTPS 打开、随机口令登录、改密
- [ ] 种子池非空三档数字、首发阵容排出、真连家宽节点出口为住宅 IP
- [ ] 五协议订阅导入客户端：Hy2 直连测速、其余家宽出口验证
- [ ] kill-switch：手动断隧道，家宽组节点断流不回落机房 IP
- [ ] 故障切换：首发失效→替补秒切、异国标签正确
- [ ] 全栈内存 RSS 记录（目标 ≤128MB）、swap/瘦身效果
- [ ] 重启机器服务自启、卸载干净（端口规则还原、数据可选删）
- [ ] arm64 机型（A1）同样流程
- [x] 绑域名 ACME 证书（homeip 子域名 Caddy+LE 已通）
- [x] 无域名 IP 证书真签（中转机：LE shortlived 160h、IP SAN、timer 每2天续、https://IP:8443 校验通过）

## 种子快照流水线

`scripts/build_seed_snapshot.py` 每 45 分钟双源积累：VPNGate 官方 API
（HTTPS 不通回退 HTTP 公开列表）+ 公开镜像滚动池
GeorgeXie2333/vpngate-list-mirror（MIT，见 NOTICE）元数据；按端点
ip:port:proto 去重、失效降级不删，ip-api 按唯一 IP 限速预判定住宅/机房。
输出 `seed/seed_pool.json.gz` 随 Release 分发，增长记 `seed/growth.jsonl`。
2026-12-12 种子为 5,063 端点/4,924 服务器/73 国/269KB gzip。
