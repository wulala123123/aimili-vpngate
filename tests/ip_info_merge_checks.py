import unittest

import vpn_utils


NOW = 1781420000.0


class IpInfoMergeTests(unittest.TestCase):
    def test_ip_api_hosting_is_datacenter_hosting(self):
        info = vpn_utils._merge_ip_info(
            "203.0.113.10",
            {
                "status": "success",
                "query": "203.0.113.10",
                "hosting": True,
                "proxy": False,
                "mobile": False,
                "org": "Example Cloud Hosting",
                "as": "AS64500",
                "asname": "EXAMPLE-CLOUD",
                "country": "United States",
            },
            None,
            NOW,
        )

        self.assertEqual(info["ip_type"], "hosting")
        self.assertEqual(info["quality"], "datacenter")
        self.assertIn("ip-api:hosting", info["ip_reasons"])

    def test_ip_api_proxy_is_hosting_proxy(self):
        info = vpn_utils._merge_ip_info(
            "203.0.113.20",
            {
                "status": "success",
                "query": "203.0.113.20",
                "hosting": False,
                "proxy": True,
                "mobile": False,
                "org": "Example ISP",
            },
            None,
            NOW,
        )

        self.assertEqual(info["ip_type"], "hosting")
        self.assertEqual(info["quality"], "proxy")
        self.assertGreaterEqual(info["ip_confidence"], 90)
        self.assertIn("ip-api:proxy", info["ip_reasons"])

    def test_ipapi_isp_without_risk_is_residential_with_higher_confidence(self):
        info = vpn_utils._merge_ip_info(
            "198.51.100.10",
            None,
            {
                "ip": "198.51.100.10",
                "is_proxy": False,
                "is_vpn": False,
                "is_tor": False,
                "is_datacenter": False,
                "is_mobile": False,
                "company": {"name": "Example Broadband", "type": "isp"},
                "asn": {"asn": 64501, "org": "Example Telecom", "type": "isp"},
            },
            NOW,
        )

        self.assertEqual(info["ip_type"], "residential")
        self.assertEqual(info["quality"], "normal")
        self.assertGreater(info["ip_confidence"], 56)
        self.assertIn("ipapi.is:asn.type=isp", info["ip_reasons"])

    def test_risk_signal_wins_over_isp_signal(self):
        info = vpn_utils._merge_ip_info(
            "198.51.100.20",
            None,
            {
                "ip": "198.51.100.20",
                "is_vpn": True,
                "is_datacenter": False,
                "company": {"name": "Example Broadband", "type": "isp"},
                "asn": {"asn": 64502, "org": "Example Telecom", "type": "isp"},
            },
            NOW,
        )

        self.assertEqual(info["ip_type"], "hosting")
        self.assertEqual(info["quality"], "proxy")
        self.assertIn("ipapi.is:vpn", info["ip_reasons"])

    def test_no_sources_returns_unknown_without_blocking(self):
        info = vpn_utils._merge_ip_info("192.0.2.10", None, None, NOW)

        self.assertEqual(info["ip_type"], "unknown")
        self.assertEqual(info["quality"], "unknown")
        self.assertIn("sources:unavailable", info["ip_reasons"])

    def test_legacy_cache_entry_gets_compatible_fields(self):
        info = vpn_utils._normalize_ip_info_entry(
            {
                "owner": "Example ISP",
                "ip_type": "residential",
                "quality": "normal",
                "cached_at": NOW,
            },
            NOW,
        )

        self.assertEqual(info["ip_type"], "residential")
        self.assertEqual(info["quality"], "normal")
        self.assertGreater(info["ip_confidence"], 0)
        self.assertIn("legacy-cache:residential/normal", info["ip_reasons"])
        self.assertEqual(info["ip_sources"][0]["name"], "legacy-cache")

    def test_ipapi_batch_mapping_response_is_supported(self):
        items = vpn_utils._extract_ipapi_is_items(
            {
                "data": {
                    "198.51.100.30": {
                        "ip": "198.51.100.30",
                        "company": {"type": "isp"},
                    }
                }
            }
        )

        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["ip"], "198.51.100.30")


if __name__ == "__main__":
    unittest.main()
