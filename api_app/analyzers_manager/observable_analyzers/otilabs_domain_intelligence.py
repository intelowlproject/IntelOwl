# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from urllib.parse import quote, urlparse

import requests

from api_app.analyzers_manager.classes import ObservableAnalyzer
from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.choices import Classification


class OTILabsDomainIntelligence(ObservableAnalyzer):
    """
    Look up a domain with the OTI Labs Domain Intelligence API: WHOIS/RDAP registration,
    DNS records, the TLS certificate, subdomains (live ones with their IPs) and
    SPF/DMARC/DKIM, in one request.

    The key is an OTI Labs key (it starts with "oti_") or a RapidAPI key subscribed to the
    same API. The path and the answer are the same for both.
    """

    url: str = "https://oti-labs.com"
    rapidapi_url: str = "https://domain-intelligence-api.p.rapidapi.com"
    _api_key_name: str

    @classmethod
    def update(cls) -> bool:
        pass

    def _domain(self) -> str:
        """The domain to look up: a URL is looked up by its hostname."""
        if self.observable_classification == Classification.URL:
            return (urlparse(self.observable_name).hostname or "").rstrip(".")
        return self.observable_name.strip().rstrip(".").lower()

    def _host_and_headers(self) -> tuple[str, dict]:
        """The host that issued the key and the headers it expects, so a key never goes to the other host."""
        key = self._api_key_name.strip()
        if key.startswith("oti_"):
            return self.url, {"X-OTI-Key": key}
        return self.rapidapi_url, {
            "X-RapidAPI-Key": key,
            "X-RapidAPI-Host": urlparse(self.rapidapi_url).hostname,
        }

    def run(self):
        """Look up the domain and return the API's answer as it is."""
        domain = self._domain()
        if not domain:
            raise AnalyzerRunException(f"Could not get a domain from {self.observable_name}")

        host, headers = self._host_and_headers()
        try:
            response = requests.get(
                f"{host}/lookup/{quote(domain, safe='')}",
                # wait for every subdomain source, up to about 20 seconds
                params={"wait": 1},
                headers={"Accept": "application/json", "User-Agent": "IntelOwl", **headers},
                timeout=45,
            )
        except requests.RequestException as e:
            raise AnalyzerRunException(e) from e

        try:
            result = response.json()
        except ValueError:
            result = None

        if response.status_code != 200 or not isinstance(result, dict):
            message = response.text[:200]
            if isinstance(result, dict):
                message = result.get("detail") or result.get("message") or message
            raise AnalyzerRunException(f"OTI Labs answered HTTP {response.status_code}: {message}")

        return result
