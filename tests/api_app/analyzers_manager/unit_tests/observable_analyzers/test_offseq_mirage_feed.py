# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from unittest.mock import patch

from api_app.analyzers_manager.classes import ObservableAnalyzer
from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.models import MirageFeedEntry
from api_app.analyzers_manager.observable_analyzers.offseq_mirage_feed import OffSeqMirageFeed
from api_app.choices import Classification
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse

# Rows from https://feeds.offseq.com/mirage-feed/latest/attackers-7d.csv (2026-12-15); the feed has no IPv6 rows
# today, so the IPv6 entries use the documentation prefix.
ATTACKERS_CSV = (
    "ip,asn,as_org,country,first_seen,last_seen,services,tags,cves,kev,attack,sensors,networks,hits,confidence\n"
    "1.4.161.232,23969,TOT Public Company Limited,TH,2026-12-10T03:00:00Z,2026-12-10T07:00:00Z,"
    "http,vpn-bruteforce;web-scan,,false,T1110,5,4,129,65\n"
    '36.255.97.39,403005,"Blatant Technologies, LLC",PK,2026-11-15T11:00:00Z,2026-12-14T23:00:00Z,'
    "http;telnet,telnet-bruteforce;web-exploit,CVE-2025-55182;CVE-2026-109618,true,"
    "T1046;T1078;T1078.001;T1110;T1114;T1190;T1595;T1595.002,10,5,915,100\n"
    "45.84.107.100,214503,QuxLabs AB,,2026-11-20T23:00:00Z,2026-12-14T21:00:00Z,http;modbus,tor-exit;web-exploit,,"
    "false,T0836;T0846;T0855;T0861;T1110;T1190;T1589.002;T1595,5,3,179,55\n"
    '45.91.20.41,9009,"VPN Consumer Milan, Italy",IT,2026-12-08T08:00:00Z,2026-12-09T03:00:00Z,'
    "http,shell-commands;vpn-exit;web-exploit,CVE-2017-9841;CVE-2025-55182,true,"
    "T1059;T1110;T1190;T1552;T1552.001;T1595;T1595.002,4,3,57,62\n"
    "129.222.242.50,14593,Space Exploration Technologies Corporation,US,2026-12-06T23:00:00Z,2026-12-10T14:00:00Z,"
    "http,cgnat;vpn-bruteforce;web-exploit,,false,T1110;T1190,5,4,104,65\n"
    "2001:db8:4:48::/64,64496,Example AS,NL,2026-12-11T00:00:00Z,2026-12-11T09:00:00Z,"
    "ssh,ssh-bruteforce,,false,T1110,3,2,40,55\n"
)
SCANNERS_IPV4 = "2.57.17.3\n2.57.17.9\n"
SCANNERS_IPV6 = "2001:bc8:1d90:3299::/64\n2001:db8:ffff::5/128\n"


def _feed(url, **kwargs):
    body = {
        OffSeqMirageFeed.url: ATTACKERS_CSV,
        OffSeqMirageFeed.scanner_urls[0]: SCANNERS_IPV4,
        OffSeqMirageFeed.scanner_urls[1]: SCANNERS_IPV6,
    }[url]
    return MockUpResponse({}, 200, text=body, content=body.encode())


class OffSeqMirageFeedTestCase(BaseAnalyzerTest):
    analyzer_class = OffSeqMirageFeed

    @staticmethod
    def get_mocked_response():
        return patch("requests.get", side_effect=_feed)

    def setUp(self):
        super().setUp()
        MirageFeedEntry.objects.all().delete()

    @staticmethod
    def _run(observable_name):
        analyzer = OffSeqMirageFeed(config={})
        analyzer.observable_name = observable_name
        analyzer.observable_classification = Classification.IP
        with patch("requests.get", side_effect=_feed):
            return analyzer.run()

    def test_update_populates_db(self):
        with patch("requests.get", side_effect=_feed):
            self.assertTrue(OffSeqMirageFeed.update())
        self.assertEqual(MirageFeedEntry.objects.filter(list_name="attackers").count(), 6)
        self.assertEqual(MirageFeedEntry.objects.filter(list_name="known_scanners").count(), 4)

    def test_failed_update_keeps_data(self):
        with patch("requests.get", side_effect=_feed):
            OffSeqMirageFeed.update()
        with patch("requests.get", return_value=MockUpResponse({}, 200, text="", content=b"")):
            self.assertFalse(OffSeqMirageFeed.update())
        self.assertEqual(MirageFeedEntry.objects.filter(list_name="attackers").count(), 6)

    def test_listed_ip_returns_its_record(self):
        result = self._run("36.255.97.39")
        self.assertTrue(result["found"])
        self.assertFalse(result["known_scanner"])
        self.assertEqual(result["as_org"], "Blatant Technologies, LLC")
        self.assertEqual(result["services"], ["http", "telnet"])
        self.assertEqual(result["cves"], ["CVE-2025-55182", "CVE-2026-109618"])
        self.assertTrue(result["kev"])
        self.assertEqual(result["confidence"], 100)

    def test_missing_country_is_none(self):
        self.assertIsNone(self._run("45.84.107.100")["country"])

    def test_ipv6_matches_its_64(self):
        result = self._run("2001:db8:4:48::abcd")
        self.assertTrue(result["found"])
        self.assertEqual(result["ip"], "2001:db8:4:48::/64")

    def test_known_scanner(self):
        self.assertEqual(self._run("2.57.17.3"), {"found": False, "known_scanner": True})
        self.assertTrue(self._run("2001:bc8:1d90:3299::1")["known_scanner"])
        self.assertTrue(self._run("2001:db8:ffff::5")["known_scanner"])
        self.assertFalse(self._run("2001:db8:ffff::6")["known_scanner"])

    def test_unlisted_ip(self):
        self.assertEqual(self._run("8.8.8.8"), {"found": False, "known_scanner": False})

    def test_invalid_ip_raises(self):
        with self.assertRaises(AnalyzerRunException):
            self._run("not-an-ip")

    def test_download_failure_on_empty_db_raises(self):
        analyzer = OffSeqMirageFeed(config={})
        analyzer.observable_name = "8.8.8.8"
        with patch.object(OffSeqMirageFeed, "update", return_value=False):
            with self.assertRaises(AnalyzerRunException):
                analyzer.run()

    class _Report:
        def __init__(self, report):
            self.report = report

    class _DataModel:
        def __init__(self):
            self.evaluation = None
            self.reliability = 5
            self.external_references = []
            self.additional_info = {}
            self.tags = None

    def _data_model(self, observable_name):
        analyzer = OffSeqMirageFeed(config={})
        analyzer.report = self._Report(self._run(observable_name))
        with patch.object(ObservableAnalyzer, "_do_create_data_model", lambda *a, **k: True):
            if not analyzer._do_create_data_model():
                return None
        data_model = self._DataModel()
        with patch.object(ObservableAnalyzer, "_update_data_model", lambda *a, **k: None):
            analyzer._update_data_model(data_model)
        return data_model

    def test_unlisted_ip_creates_no_data_model(self):
        self.assertIsNone(self._data_model("8.8.8.8"))

    def test_attacker_is_malicious(self):
        dm = self._data_model("36.255.97.39")
        self.assertEqual(dm.evaluation, "malicious")
        self.assertEqual(dm.reliability, 10)
        self.assertEqual(dm.asn, 403005)
        self.assertEqual(dm.external_references, ["https://feeds.offseq.com/ip/36.255.97.39"])
        self.assertEqual(dm.tags, [])

    def test_shared_address_is_capped_below_the_malicious_floor(self):
        # VPN brute force only (confidence 65) and carrier-grade NAT, capped at 50 like the feed's STIX
        for ip in ("1.4.161.232", "129.222.242.50"):
            dm = self._data_model(ip)
            self.assertEqual(dm.evaluation, "malicious")
            self.assertEqual(dm.reliability, 5)

    def test_tor_exit_is_tagged_not_evaluated(self):
        dm = self._data_model("45.84.107.100")
        self.assertIsNone(dm.evaluation)
        self.assertEqual(dm.tags, ["anonymizer", "tor_exit_node"])

    def test_vpn_exit_is_tagged_not_evaluated(self):
        dm = self._data_model("45.91.20.41")
        self.assertIsNone(dm.evaluation)
        self.assertEqual(dm.tags, ["anonymizer"])

    def test_known_scanner_is_tagged_not_evaluated(self):
        dm = self._data_model("2.57.17.9")
        self.assertIsNone(dm.evaluation)
        self.assertEqual(dm.tags, ["scanner"])
