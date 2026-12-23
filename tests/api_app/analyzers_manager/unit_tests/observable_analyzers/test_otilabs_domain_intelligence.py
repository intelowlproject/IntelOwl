# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from unittest.mock import patch

from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.models import AnalyzerConfig
from api_app.analyzers_manager.observable_analyzers.otilabs_domain_intelligence import (
    OTILabsDomainIntelligence,
)
from api_app.choices import Classification
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse

# trimmed copy of a real /lookup response for example.com (lists shortened)
MOCK_RESPONSE = {
    "domain": "example.com",
    "elapsed_ms": 74,
    "cached": {"dns": False, "ssl": True, "whois": False, "subdomains": True, "email_security": False},
    "dns": {
        "A": ["104.20.23.154", "172.66.147.243"],
        "AAAA": ["2606:4700:10::6814:179a", "2606:4700:10::ac42:93f3"],
        "MX": ["0 ."],
        "TXT": ['"v=spf1 -all"'],
        "NS": ["elliott.ns.cloudflare.com.", "hera.ns.cloudflare.com."],
        "CAA": [],
        "SOA": ["elliott.ns.cloudflare.com. dns.cloudflare.com. 2416374680 10000 2400 604800 1800"],
    },
    "ssl": {
        "issuer": "CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US",
        "subject": "CN=example.com",
        "valid_from": "2026-09-26T22:49:11+00:00",
        "valid_to": "2026-12-25T22:56:35+00:00",
        "days_until_expiry": 81,
        "serial_number": "2569673129085639595562975411803018896",
        "sans": ["example.com", "*.example.com"],
        "signature_algorithm": "ecdsa-with-SHA256",
    },
    "whois": {
        "registrar": "RESERVED-Internet Assigned Numbers Authority",
        "created": "1995-08-14T04:00:00Z",
        "updated": "2026-08-14T08:01:43Z",
        "expires": "2027-08-13T04:00:00Z",
        "nameservers": ["ELLIOTT.NS.CLOUDFLARE.COM", "HERA.NS.CLOUDFLARE.COM"],
        "status": ["client delete prohibited", "client transfer prohibited"],
        "_source": "rdap.org",
    },
    "subdomains": {
        "count": 18535,
        "live_count": 0,
        "returned": 3,
        "subdomains": ["0000.example.com", "001.example.com", "01.example.com"],
        "live": [],
        "pools": [{"zone": "*.static.example.com", "count": 271}],
        "sources_used": ["certspotter: 2 found", "virustotal: 123 found", "subfinder: 19064 found"],
    },
    "email_security": {
        "spf": {"present": True, "records": ["v=spf1 -all"]},
        "dmarc": {"present": True, "records": ["v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s"]},
        "dkim": {
            "found": ["google"],
            "records": [{"selector": "google", "records": ["v=DKIM1; p="]}],
            "note": (
                "Probed common selectors (Google, Microsoft 365, Mailchimp, SendGrid, etc.). "
                "Custom or hash-based selectors aren't auto-discoverable."
            ),
        },
    },
}


class OTILabsDomainIntelligenceTestCase(BaseAnalyzerTest):
    """OTILabsDomainIntelligence with every request mocked."""

    analyzer_class = OTILabsDomainIntelligence

    @staticmethod
    def get_mocked_response():
        return patch("requests.get", return_value=MockUpResponse(MOCK_RESPONSE, 200))

    @classmethod
    def get_extra_config(cls) -> dict:
        return {"_api_key_name": "oti_dummy"}

    def _analyzer(self, classification, value, key="oti_dummy"):
        """The analyzer, ready to run on an observable with the given key."""
        config = AnalyzerConfig.objects.get(python_module=self.analyzer_class.python_module)
        analyzer = self._setup_analyzer(config, classification, value)
        analyzer._api_key_name = key
        return analyzer

    def _request(self, analyzer):
        """Run the analyzer and return the URL and headers of its only request."""
        with patch("requests.get", return_value=MockUpResponse(MOCK_RESPONSE, 200)) as mock_get:
            self.assertEqual(analyzer.run(), MOCK_RESPONSE)
        mock_get.assert_called_once()
        return mock_get.call_args.args[0], mock_get.call_args.kwargs["headers"]

    def test_url_is_looked_up_by_hostname(self):
        """The path and query of a URL are not sent."""
        url, _ = self._request(self._analyzer(Classification.URL, "https://login.example.com/reset?id=1"))
        self.assertEqual(url, "https://oti-labs.com/lookup/login.example.com")

    def test_oti_labs_key_goes_only_to_oti_labs(self):
        """A key that starts with oti_ is sent to oti-labs.com only."""
        url, headers = self._request(self._analyzer(Classification.DOMAIN, "example.com"))
        self.assertEqual(url, "https://oti-labs.com/lookup/example.com")
        self.assertEqual(headers["X-OTI-Key"], "oti_dummy")
        self.assertNotIn("X-RapidAPI-Key", headers)

    def test_rapidapi_key_goes_only_to_rapidapi(self):
        """Any other key is sent to the RapidAPI host only."""
        url, headers = self._request(self._analyzer(Classification.DOMAIN, "example.com", key="dummy"))
        self.assertEqual(url, "https://domain-intelligence-api.p.rapidapi.com/lookup/example.com")
        self.assertEqual(headers["X-RapidAPI-Key"], "dummy")
        self.assertEqual(headers["X-RapidAPI-Host"], "domain-intelligence-api.p.rapidapi.com")
        self.assertNotIn("X-OTI-Key", headers)

    def test_errors_carry_the_status_and_the_api_message(self):
        """A refused request fails with the HTTP status and the reason the API gave."""
        cases = [
            (401, {"error": "Unauthorized", "detail": "Unknown OTI Labs key."}, "Unknown OTI Labs key."),
            (402, {"error": "Payment Required", "detail": "No requests left."}, "No requests left."),
            (403, {"message": "You are not subscribed to this API."}, "You are not subscribed"),
            (429, {"message": "Too many requests"}, "Too many requests"),
        ]
        for status, body, message in cases:
            with self.subTest(status=status):
                analyzer = self._analyzer(Classification.DOMAIN, "example.com")
                with (
                    patch("requests.get", return_value=MockUpResponse(body, status)),
                    self.assertRaises(AnalyzerRunException) as raised,
                ):
                    analyzer.run()
                self.assertIn(f"HTTP {status}: {message}", str(raised.exception))
