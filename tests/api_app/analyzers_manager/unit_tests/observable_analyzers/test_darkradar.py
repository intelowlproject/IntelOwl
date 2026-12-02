# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

"""Unit tests for the DarkRadar observable analyzer."""

from unittest.mock import patch

from api_app.analyzers_manager.exceptions import AnalyzerConfigurationException, AnalyzerRunException
from api_app.analyzers_manager.observable_analyzers.darkradar import DarkRadar
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse

SOURCE = {"name": "Dark Radar", "url": "https://darkradar.com", "details": "https://darkradar.com/register"}

# Shapes copied from free (no key) answers of https://api.darkradar.com/api/data (2026-12-01).
DOMAIN = {
    "success": True,
    "message": "Successfully retrieved",
    "data": {
        "level": "teaser",
        "searchType": "domain",
        "found": True,
        "range": "1000+",
        "counts": {"total": 1876343, "employees": 85, "users": 1876258, "thirdParties": 56},
        "categories": {"employee": 0, "user": 100, "thirdParty": 0},
        "lastSeen": "2026-09",
        "lastEmployee": "2026-09-30",
        "lastUser": "2026-06-19",
        "families": [{"name": "LUMMAC", "share": 89}, {"name": "VIDAR", "share": 3}],
        "sample": {"identity": "m***@example.com", "seenMonth": "2026-09", "category": "employee"},
        "privacyNote": True,
        "source": SOURCE,
    },
}
EMAIL = {
    "success": True,
    "data": {
        "level": "teaser",
        "searchType": "email",
        "found": True,
        "lastSeen": "2026-10",
        "services": "100-999",
        "stealerFamily": "LUMMAC",
        "privacyNote": True,
        "source": SOURCE,
    },
}
NOT_FOUND = {
    "success": True,
    "data": {"level": "teaser", "searchType": "username", "found": False, "source": SOURCE},
}
LIMIT = {
    "success": False,
    "message": "You have reached today's free search limit. Create an account to keep searching: "
    "https://darkradar.com/register",
    "error": {"code": 429, "details": {"scope": "anonymous_ip", "limit": 20, "windowMinutes": 1440}},
}


class DarkRadarTestCase(BaseAnalyzerTest):
    analyzer_class = DarkRadar

    @staticmethod
    def get_mocked_response():
        return patch("requests.get", return_value=MockUpResponse(DOMAIN, 200))

    # The base class only asserts that a run returns a non-empty object. These
    # cover the request for each observable and the error answers.

    @staticmethod
    def _analyzer(observable_name, classification, api_key=""):
        analyzer = DarkRadar(config={})
        analyzer.observable_name = observable_name
        analyzer.observable_classification = classification
        analyzer._api_key_name = api_key
        return analyzer

    @patch("requests.get", return_value=MockUpResponse(DOMAIN, 200))
    def test_domain_returns_the_summary_without_a_key(self, mock_get):
        self.assertEqual(self._analyzer("example.com", "domain").run(), DOMAIN["data"])
        self.assertEqual(mock_get.call_args.args[0], "https://api.darkradar.com/api/data")
        self.assertEqual(
            mock_get.call_args.kwargs["params"], {"searchType": "domain", "searchValue": "example.com"}
        )
        self.assertNotIn("x-api-key", mock_get.call_args.kwargs["headers"])

    @patch("requests.get", return_value=MockUpResponse(EMAIL, 200))
    def test_generic_email_is_searched_as_an_email(self, mock_get):
        self.assertTrue(self._analyzer("john@example.com", "generic").run()["found"])
        self.assertEqual(mock_get.call_args.kwargs["params"]["searchType"], "email")

    @patch("requests.get", return_value=MockUpResponse(NOT_FOUND, 200))
    def test_generic_non_email_is_searched_as_a_username(self, mock_get):
        self.assertFalse(self._analyzer("johndoe123", "generic").run()["found"])
        self.assertEqual(
            mock_get.call_args.kwargs["params"], {"searchType": "username", "searchValue": "johndoe123"}
        )

    @patch("requests.get", return_value=MockUpResponse(EMAIL, 200))
    def test_a_key_is_sent_as_x_api_key(self, mock_get):
        self._analyzer("john@example.com", "generic", "secret").run()
        self.assertEqual(mock_get.call_args.kwargs["headers"]["x-api-key"], "secret")

    @patch("requests.get", return_value=MockUpResponse(LIMIT, 429))
    def test_the_daily_limit_raises_with_its_message(self, mock_get):
        with self.assertRaisesRegex(
            AnalyzerRunException, "HTTP 429: You have reached today's free search limit"
        ):
            self._analyzer("example.com", "domain").run()

    def test_ip_is_not_supported(self):
        with self.assertRaises(AnalyzerConfigurationException):
            self._analyzer("8.8.8.8", "ip").run()
