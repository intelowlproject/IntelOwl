from unittest.mock import patch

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

    def setUp(self):
        super().setUp()
        # BaseAnalyzerTest is a plain unittest.TestCase, so the database is not rolled
        # back between tests and rows created by another test in this class are still
        # there. Start from an empty table.
        SpamhausDropItem.objects.all().delete()

    @staticmethod
    def _create_range(cidr, sblid):
        return SpamhausDropItem.objects.create(
            data_type="ipv4",
            value=cidr,
            network_address=cidr.split("/")[0],
            details={"cidr": cidr, "sblid": sblid, "rir": "apnic"},
        )

    def _seed_ranges(self):
        self._create_range("1.10.16.0/20", "SBL256894")
        self._create_range("2.56.192.0/19", "SBL459831")

    def _run_for_ip(self, ip):
        analyzer = self._setup_analyzer(None, "ip", ip)
        return analyzer.run()

    def test_ip_inside_a_listed_range_is_found(self):
        """Every address of a listed range matches, not just the network address."""
        self._seed_ranges()

        for ip in ("1.10.16.0", "1.10.16.1", "1.10.20.55", "1.10.31.255"):
            with self.subTest(ip=ip):
                response = self._run_for_ip(ip)

                self.assertTrue(response["found"], f"{ip} is inside 1.10.16.0/20")
                self.assertEqual(
                    [item["cidr"] for item in response["details"]],
                    ["1.10.16.0/20"],
                )

    def test_ip_just_outside_a_listed_range_is_not_found(self):
        self._seed_ranges()

        for ip in ("1.10.15.255", "1.10.32.0", "8.8.8.8"):
            with self.subTest(ip=ip):
                response = self._run_for_ip(ip)

                self.assertFalse(response["found"], f"{ip} is not inside any listed range")

    def test_ip_in_a_nested_range_returns_both_entries(self):
        self._seed_ranges()
        self._create_range("1.10.16.0/24", "SBL_NESTED")

        response = self._run_for_ip("1.10.16.5")

        self.assertTrue(response["found"])
        self.assertEqual(
            sorted(item["cidr"] for item in response["details"]),
            ["1.10.16.0/20", "1.10.16.0/24"],
        )

    def test_ip_in_an_overlapping_range_with_a_different_start_is_found(self):
        """Overlapping ranges that do not share a network address both match."""
        self._seed_ranges()
        self._create_range("1.10.24.0/21", "SBL_OVERLAP")

        response = self._run_for_ip("1.10.24.5")

        self.assertTrue(response["found"])
        self.assertEqual(
            [item["cidr"] for item in response["details"]],
            ["1.10.16.0/20", "1.10.24.0/21"],
        )
