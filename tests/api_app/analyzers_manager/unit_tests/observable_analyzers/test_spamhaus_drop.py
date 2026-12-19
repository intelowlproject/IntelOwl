from types import SimpleNamespace
from unittest.mock import patch

from api_app.choices import Classification
from api_app.analyzers_manager.models import SpamhausDropItem
from api_app.analyzers_manager.observable_analyzers.spamhaus_drop import SpamhausDropV4
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse


class SpamhausDropV4TestCase(BaseAnalyzerTest):
    analyzer_class = SpamhausDropV4

    @staticmethod
    def get_mocked_response():
        mock_data = (
            '{"cidr": "1.10.16.0/20", "sblid": "SBL256894", "rir": "apnic"}\n'
            '{"cidr": "2.56.192.0/19", "sblid": "SBL459831", "rir": "ripencc"}\n'
            '{"asn": 6517, "rir": "arin", "domain": "zeromist.net", "cc": "US", "asname": "ZEROMIST-AS-1"}\n'
            '{"cidr": "2001:678:738::/48", "sblid": "SBL635837", "rir": "ripencc"}'
        )
        return patch(
            "requests.get",
            return_value=MockUpResponse(mock_data, 200),
        )

    def test_ip_matching_within_and_outside_ranges(self):
        ranges = [
            {"cidr": "1.10.16.0/20", "sblid": "listed"},
            {"cidr": "1.10.20.0/27", "sblid": "non_matching_predecessor"},
            {"cidr": "2.56.192.0/19", "sblid": "other"},
        ]
        analyzer = SpamhausDropV4(None)
        analyzer.observable_classification = Classification.IP

        with (
            patch.object(SpamhausDropItem.objects, "exists", return_value=True),
            patch.object(
                SpamhausDropItem.objects,
                "filter",
                return_value=[SimpleNamespace(details=item) for item in ranges],
            ),
        ):
            for ip in ("1.10.16.0", "1.10.20.55", "1.10.31.255"):
                with self.subTest(ip=ip):
                    analyzer.observable_name = ip
                    result = analyzer.run()
                    self.assertTrue(result["found"])
                    self.assertEqual(
                        [item["sblid"] for item in result["details"]],
                        ["listed"],
                    )

            for ip in ("1.10.15.255", "1.10.32.0"):
                with self.subTest(ip=ip):
                    analyzer.observable_name = ip
                    self.assertEqual(analyzer.run(), {"found": False})

    def test_ip_matching_overlapping_ranges(self):
        ranges = [
            {"cidr": "1.10.0.0/16", "sblid": "parent"},
            {"cidr": "1.10.16.0/20", "sblid": "listed"},
        ]
        analyzer = SpamhausDropV4(None)
        analyzer.observable_classification = Classification.IP
        analyzer.observable_name = "1.10.20.55"

        with (
            patch.object(SpamhausDropItem.objects, "exists", return_value=True),
            patch.object(
                SpamhausDropItem.objects,
                "filter",
                return_value=[SimpleNamespace(details=item) for item in ranges],
            ),
        ):
            result = analyzer.run()

        self.assertTrue(result["found"])
        self.assertEqual([item["sblid"] for item in result["details"]], ["parent", "listed"])
