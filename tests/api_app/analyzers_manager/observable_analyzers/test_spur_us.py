# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

import unittest
from unittest.mock import MagicMock, patch

import requests

from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.observable_analyzers.spur_us import SpurUs


class TestSpurUsAnalyzer(unittest.TestCase):
    def _make_analyzer(self, observable_name="8.8.8.8", api_key=None):
        analyzer = SpurUs.__new__(SpurUs)
        analyzer.observable_name = observable_name
        analyzer.url = SpurUs.url
        analyzer.timeout = SpurUs.timeout
        if api_key is not None:
            analyzer._api_key = api_key
        return analyzer

    def test_update_returns_true(self):
        analyzer = self._make_analyzer()
        self.assertTrue(analyzer.update())

    @patch("api_app.analyzers_manager.observable_analyzers.spur_us.requests.get")
    def test_run_success_with_api_key(self, mock_get):
        mock_response = MagicMock()
        mock_response.json.return_value = {
            "ip": "8.8.8.8",
            "as": {"number": 15169, "organization": "Google LLC"},
            "infrastructure": "datacenter",
        }
        mock_response.raise_for_status.return_value = None
        mock_get.return_value = mock_response

        analyzer = self._make_analyzer(observable_name="8.8.8.8", api_key="test-token")
        result = analyzer.run()

        self.assertEqual(result["ip"], "8.8.8.8")
        mock_get.assert_called_once_with(
            "https://api.spur.us/v1/8.8.8.8",
            headers={"Token": "test-token"},
            timeout=10,
        )

    @patch("api_app.analyzers_manager.observable_analyzers.spur_us.requests.get")
    def test_run_request_exception_raises_analyzer_run_exception(self, mock_get):
        mock_get.side_effect = requests.RequestException("connection failed")
        analyzer = self._make_analyzer()

        with self.assertRaises(AnalyzerRunException):
            analyzer.run()
