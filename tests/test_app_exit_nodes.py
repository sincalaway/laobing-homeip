"""App 出口节点接口的纯逻辑测试：payload 分组/选优/黑名单。"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import laobing_features as lb


def node(id, code, country, status="available", lat=100, ip_type="residential"):
    return {"id": id, "country_short": code, "country": country,
            "ip": f"203.0.113.{abs(hash(id)) % 200 + 1}",
            "probe_status": status, "latency_ms": lat,
            "ip_type": ip_type, "isp": "Test ISP", "asn": "AS64500"}


class AppExitNodesTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.nodes = [
            node("jp1", "JP", "日本", lat=80),
            node("jp2", "JP", "日本", lat=200),
            node("kr1", "KR", "韩国", lat=90),
            node("us1", "US", "美国", status="unavailable"),
            node("cn1", "CN", "中国", lat=50),
        ]
        self.state = {"active_openvpn_node_id": "jp1",
                      "proxy_ip": "198.51.100.9", "proxy_ok": True}

    def test_payload_current_countries_and_available_only(self):
        p = lb.app_exit_payload(self.dir, self.nodes, self.state)
        self.assertTrue(p["ok"])
        self.assertEqual(p["current"]["id"], "jp1")
        self.assertEqual(p["current"]["exit_ip"], "198.51.100.9")
        self.assertTrue(p["current"]["exit_verified"])
        codes = {c["code"]: c for c in p["countries"]}
        self.assertEqual(codes["JP"]["available"], 2)
        self.assertNotIn("US", codes)  # 无可用节点不列
        ids = [n["id"] for n in p["nodes"]]
        self.assertNotIn("us1", ids)  # 列出来必须能切
        self.assertTrue(all(n["purity"]["score"] is not None
                            for n in p["nodes"]))
        self.assertTrue(next(n for n in p["nodes"]
                             if n["id"] == "jp1")["active"])

    def test_pick_country_avoids_active(self):
        picked = lb.pick_country_node(self.nodes, self.state, "JP")
        self.assertEqual(picked["id"], "jp2")
        self.assertEqual(
            lb.pick_country_node(self.nodes, self.state, "KR")["id"], "kr1")
        self.assertIsNone(lb.pick_country_node(self.nodes, self.state, "US"))
        self.assertIsNone(lb.pick_country_node(self.nodes, self.state, "XX"))
        self.assertIsNone(lb.pick_country_node(
            self.nodes, self.state, "CN", blacklist=["CN"]))


if __name__ == "__main__":
    unittest.main()
