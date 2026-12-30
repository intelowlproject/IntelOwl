# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from unittest import TestCase
from unittest.mock import patch

from api_app.ingestors_manager.exceptions import IngestorRunException
from api_app.ingestors_manager.ingestors.threatfox import ThreatFox
from tests.mock_utils import MockUpResponse


class ThreatFoxIngestorTestCase(TestCase):
    @staticmethod
    def _make_ingestor(days: int = 1) -> ThreatFox:
        ingestor = ThreatFox.__new__(ThreatFox)
        ingestor.days = days
        ingestor._service_api_key = "test-key"
        return ingestor

    def test_run_strips_port_from_ipv4_and_ipv6(self):
        payload = {
            "query_status": "ok",
            "data": [
                {"ioc": "1.2.3.4:443", "ioc_type": "ip:port"},
                {"ioc": "[2001:db8::1]:8443", "ioc_type": "ip:port"},
                {"ioc": "2001:db8::2:8080", "ioc_type": "ip:port"},
                {"ioc": "evil.example", "ioc_type": "domain"},
            ],
        }
        with patch("requests.post", return_value=MockUpResponse(payload, 200)):
            result = list(self._make_ingestor().run())

        self.assertEqual(
            result,
            ["1.2.3.4", "2001:db8::1", "2001:db8::2", "evil.example"],
        )

    def test_run_raises_on_invalid_query_status(self):
        payload = {"query_status": "no_result", "data": []}
        with (
            patch("requests.post", return_value=MockUpResponse(payload, 200)),
            self.assertRaises(IngestorRunException),
        ):
            list(self._make_ingestor().run())

    def test_run_raises_on_non_list_data(self):
        payload = {"query_status": "ok", "data": None}
        with (
            patch("requests.post", return_value=MockUpResponse(payload, 200)),
            self.assertRaises(IngestorRunException),
        ):
            list(self._make_ingestor().run())
