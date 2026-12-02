# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.
from unittest.mock import patch

from api_app.ingestors_manager.ingestors.threatfox import ThreatFox
from api_app.ingestors_manager.models import IngestorConfig
from tests import CustomTestCase
from tests.mock_utils import MockUpResponse


class ThreatFoxIngestorTestCase(CustomTestCase):
    fixtures = [
        "api_app/fixtures/0001_user.json",
    ]

    def test_threatfox_respects_limit(self):
        config = IngestorConfig.objects.get(python_module=ThreatFox.python_module)
        ingestor = ThreatFox(config)
        ingestor.days = 1
        ingestor.limit = 2

        mock_payload = {
            "query_status": "ok",
            "data": [
                {"ioc": "1.1.1.1:443", "ioc_type": "ip:port"},
                {"ioc": "example.org", "ioc_type": "domain"},
                {"ioc": "2.2.2.2", "ioc_type": "ip:port"},
            ],
        }
        with patch("requests.post", return_value=MockUpResponse(mock_payload, 200)):
            results = list(ingestor.run())

        self.assertEqual(results, ["1.1.1.1", "example.org"])
