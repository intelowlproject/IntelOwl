import inspect
from unittest.mock import patch

from api_app.analyzers_manager.models import AnalyzerConfig
from api_app.analyzers_manager.observable_analyzers.censys import Censys
from api_app.models import Parameter
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse


class CensysTestCase(BaseAnalyzerTest):
    analyzer_class = Censys

    @staticmethod
    def get_mocked_response():
        mock_response = {
            "code": 200,
            "status": "OK",
            "result": {
                "ip": "8.8.8.8",
                "services": [{"port": 53, "service_name": "DNS", "transport_protocol": "UDP"}],
                "location": {
                    "continent": "North America",
                    "country": "United States",
                    "country_code": "US",
                    "city": "Mountain View",
                    "coordinates": {"latitude": 37.4056, "longitude": -122.0775},
                },
                "autonomous_system": {
                    "asn": 15169,
                    "description": "Google LLC",
                    "name": "Google LLC",
                    "country_code": "US",
                },
            },
        }

        return patch(
            "requests.get",
            return_value=MockUpResponse(mock_response, 200),
        )

    def test_run_uses_the_platform_endpoint_with_a_bearer_token(self):
        """v3 replaced /v2/hosts/{ip} and basic auth with a PAT bearer token."""
        config = AnalyzerConfig.objects.filter(python_module=self.analyzer_class.python_module).first()
        if config is None:
            self.skipTest("no AnalyzerConfig registered for Censys")

        analyzer = self._setup_analyzer(config, "ip", "8.8.8.8")

        with patch("requests.get", return_value=MockUpResponse({"result": {}}, 200)) as mock_get:
            analyzer.run()

        args, kwargs = mock_get.call_args
        self.assertEqual(
            args[0],
            "https://api.platform.censys.io/v3/global/asset/host/8.8.8.8",
        )
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test_token")
        self.assertIn("Accept", kwargs["headers"])

    def test_run_sends_the_organization_id_when_one_is_configured(self):
        """An organization PAT without X-Organization-ID is billed to the free account."""
        config = AnalyzerConfig.objects.filter(python_module=self.analyzer_class.python_module).first()
        if config is None:
            self.skipTest("no AnalyzerConfig registered for Censys")

        analyzer = self._setup_analyzer(config, "ip", "8.8.8.8")
        analyzer.organization_id = "org_123"

        with patch("requests.get", return_value=MockUpResponse({"result": {}}, 200)) as mock_get:
            analyzer.run()

        _, kwargs = mock_get.call_args
        self.assertEqual(kwargs["headers"]["X-Organization-ID"], "org_123")
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test_token")

    def test_migration_0212_makes_the_token_required_and_the_legacy_pair_optional(self):
        """A PAT-only install must be runnable, and the retired pair must not block it."""
        params = {
            param.name: param
            for param in Parameter.objects.filter(python_module=self.analyzer_class.python_module)
        }

        self.assertIn("api_token", params, "migration 0212 did not create the api_token parameter")
        token = params["api_token"]
        self.assertTrue(token.required)
        self.assertTrue(token.is_secret)
        for legacy in ("api_id_name", "api_secret_name"):
            self.assertIn(legacy, params)
            self.assertFalse(params[legacy].required)
        # the injected attribute name is derived from this flag, and getting it
        # wrong is how the org header silently stopped being sent
        self.assertIn("organization_id", params)
        self.assertFalse(params["organization_id"].is_secret)

    def test_declared_attributes_match_the_names_the_parameter_flags_produce(self):
        """Plugin.config() prefixes secrets with '_'; run() must read the same names."""
        params = {
            param.name: param
            for param in Parameter.objects.filter(python_module=self.analyzer_class.python_module)
            if param.name in ("api_token", "organization_id", "api_id_name", "api_secret_name")
        }
        self.assertTrue(params, "no Censys parameters found")

        expected = {f"_{name}" if param.is_secret else name for name, param in params.items()}
        declared = expected - set(dir(self.analyzer_class))
        self.assertFalse(
            declared,
            f"config() would set attributes the class never declares: {sorted(declared)}",
        )

        # the class declaring a name is not the same as run() reading it: reading
        # the wrong one is exactly how the org header stopped being sent
        source = inspect.getsource(self.analyzer_class.run)
        unread = [name for name in expected if f"self.{name}" not in source]
        self.assertFalse(
            unread,
            f"run() never reads the attribute config() sets for: {sorted(unread)}",
        )

    def test_run_without_a_token_falls_back_to_basic_auth(self):
        """Existing configurations keep loading; the fallback sends the legacy pair."""
        config = AnalyzerConfig.objects.filter(python_module=self.analyzer_class.python_module).first()
        if config is None:
            self.skipTest("no AnalyzerConfig registered for Censys")

        analyzer = self._setup_analyzer(config, "ip", "8.8.8.8")
        analyzer._api_token = ""

        with patch("requests.get", return_value=MockUpResponse({"result": {}}, 200)) as mock_get:
            analyzer.run()

        _, kwargs = mock_get.call_args
        self.assertEqual(kwargs["auth"], ("test_api_id", "test_api_secret"))
        self.assertNotIn("Authorization", kwargs["headers"])

    @classmethod
    def get_extra_config(cls) -> dict:
        return {
            "censys_analysis": "search",
            "_api_token": "test_token",
            "organization_id": "",
            "_api_id_name": "test_api_id",
            "_api_secret_name": "test_api_secret",
        }
