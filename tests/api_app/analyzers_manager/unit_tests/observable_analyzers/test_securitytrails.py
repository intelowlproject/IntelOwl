# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from types import SimpleNamespace
from unittest.mock import patch

from api_app.analyzers_manager.observable_analyzers.securitytrails import SecurityTrails
from api_app.choices import Classification
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse


class SecurityTrailsTestCase(BaseAnalyzerTest):
    analyzer_class = SecurityTrails

    @staticmethod
    def get_mocked_response():
        return patch("requests.get", return_value=MockUpResponse({"test": "value"}, 200))

    @classmethod
    def get_extra_config(cls) -> dict:
        return {
            "_api_key_name": "fake_key",
            "securitytrails_analysis": "current",  # Choose one: "current" or "history"
            "securitytrails_current_type": "subdomains",  # Choose one: "details", "subdomains", "tags"
            "securitytrails_history_type": "dns",  # If history, choose: "whois" or "dns"
        }

    def test_history_types_request_the_expected_endpoints(self):
        config = SimpleNamespace(name="Securitytrails")
        for history_type, endpoint in (
            ("whois", "history/example.com/whois"),
            ("dns", "history/example.com/dns/a"),
        ):
            with self.subTest(history_type=history_type):
                analyzer = self._setup_analyzer(config, Classification.DOMAIN, "example.com")
                analyzer.securitytrails_analysis = "history"
                analyzer.securitytrails_history_type = history_type

                with patch(
                    "requests.get",
                    return_value=MockUpResponse({"test": "value"}, 200),
                ) as mock_get:
                    analyzer.run()

                mock_get.assert_called_once_with(
                    f"{analyzer.url}{endpoint}",
                    headers={"apikey": "fake_key", "Content-Type": "application/json"},
                )
