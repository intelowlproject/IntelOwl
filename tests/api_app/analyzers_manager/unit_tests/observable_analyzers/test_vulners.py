from unittest.mock import patch

from api_app.analyzers_manager.models import AnalyzerConfig
from api_app.analyzers_manager.observable_analyzers.vulners import Vulners
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse


class VulnersTestCase(BaseAnalyzerTest):
    analyzer_class = Vulners

    @staticmethod
    def get_mocked_response():
        return patch(
            "requests.post",
            return_value=MockUpResponse({"result": "OK", "data": {"score": [6.5, "NONE"]}}, 200),
        )

    @classmethod
    def get_extra_config(cls):
        return {"_api_key_name": "dummy_key", "score_AI": True}

    def test_database_search_pagination(self):
        config = AnalyzerConfig.objects.get(name="Vulners")
        analyzer = self._setup_analyzer(config, "generic", "CVE-2021-44228")
        analyzer.score_AI = False

        with self.get_mocked_response() as mock_post:
            analyzer.run()

        mock_post.assert_called_once()
        payload = mock_post.call_args.kwargs["json"]
        self.assertEqual(payload["skip"], 0)
        self.assertEqual(payload["size"], 5)
