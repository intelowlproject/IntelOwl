# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock

from api_app.connectors_manager.classes import CTIConnector


class _DummyCTIConnector(CTIConnector):
    def run(self) -> dict:
        return {}


class CTIConnectorTestCase(TestCase):
    def _make_connector(self, data_model):
        connector = _DummyCTIConnector(MagicMock())
        connector._job = SimpleNamespace(data_model=data_model)
        return connector

    def test_get_enrichment_summary_preserves_zero_reliability(self):
        data_model = SimpleNamespace(
            evaluation="malicious",
            malware_family=None,
            kill_chain_phase="",
            reliability=0,
            related_threats=[],
            tags=["phishing"],
            external_references=[],
        )
        connector = self._make_connector(data_model)

        self.assertEqual(
            connector.get_enrichment_summary(),
            {
                "evaluation": "malicious",
                "reliability": 0,
                "data_model_tags": ["phishing"],
            },
        )

    def test_get_enrichment_summary_excludes_none_and_empty_values(self):
        data_model = SimpleNamespace(
            evaluation=None,
            malware_family="",
            kill_chain_phase=None,
            reliability=None,
            related_threats=[],
            tags=[],
            external_references=[],
        )
        connector = self._make_connector(data_model)

        self.assertEqual(connector.get_enrichment_summary(), {})

    def test_get_enrichment_summary_without_data_model(self):
        connector = self._make_connector(None)

        self.assertFalse(connector.has_data_model)
        self.assertEqual(connector.get_enrichment_summary(), {})
