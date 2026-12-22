"""订阅五协议回归：SOCKS5 入站保留生成，但不进订阅/短链/Clash。"""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import laobing_singbox as sg

class FiveProtocolTests(unittest.TestCase):
    def test_socks_inbound_kept_not_in_subscription(self):
        s = sg.default_settings("203.0.113.10")
        cfg = sg.build_config(s)
        self.assertIn("in-socks", [i["tag"] for i in cfg["inbounds"]])
        links = sg.share_links(s)
        self.assertEqual(sorted(links), ["anytls","hy2","tuic","vless","vmess"])
        self.assertNotIn("socks://", "\n".join(links.values()))
        self.assertNotIn("socks5", sg.clash_yaml(s))
        self.assertNotIn("SOCKS5", sg.clash_yaml(s))
        home = [o for o in cfg["outbounds"] if o["tag"]=="home"][0]
        self.assertEqual((home["server"], home["server_port"]), ("127.0.0.1", 8500))

    def test_hy2_brutal_bandwidth_both_ends(self):
        # Brutal 须服务端入站与客户端链接同时声明带宽，缺一端回落 BBR
        s = sg.default_settings("203.0.113.10")
        cfg = sg.build_config(s)
        hy2 = [i for i in cfg["inbounds"] if i["type"] == "hysteria2"][0]
        # 入站方向以服务器为准：up=服务器发送=客户端下载
        self.assertEqual(hy2["up_mbps"], sg.HY2_DOWN_MBPS)
        self.assertEqual(hy2["down_mbps"], sg.HY2_UP_MBPS)
        link = sg.share_links(s)["hy2"]
        self.assertIn(f"upmbps={sg.HY2_UP_MBPS}", link)
        self.assertIn(f"downmbps={sg.HY2_DOWN_MBPS}", link)
        clash = sg.clash_yaml(s)
        self.assertIn(f'up: "{sg.HY2_UP_MBPS} Mbps"', clash)
        self.assertIn(f'down: "{sg.HY2_DOWN_MBPS} Mbps"', clash)

if __name__ == "__main__":
    unittest.main()
