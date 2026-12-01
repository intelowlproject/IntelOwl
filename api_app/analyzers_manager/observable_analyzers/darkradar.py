# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

import logging
import re

import requests

from api_app.analyzers_manager.classes import ObservableAnalyzer
from api_app.analyzers_manager.exceptions import AnalyzerConfigurationException, AnalyzerRunException
from api_app.choices import Classification

logger = logging.getLogger(__name__)

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class DarkRadar(ObservableAnalyzer):
    """Check whether a domain, an email address or a username appears in infostealer logs.

    One request to https://api.darkradar.com/api/data. It needs no API key
    (https://darkradar.com/docs/free-api) and returns a masked summary; an
    optional key, sent as the x-api-key header, returns a more detailed report.
    A GENERIC observable is searched as an email address when it looks like one
    and as a username otherwise.
    """

    url: str = "https://api.darkradar.com/api/data"
    _api_key_name: str = ""

    @classmethod
    def update(cls) -> bool:
        pass

    def _search_type(self) -> str:
        if self.observable_classification == Classification.DOMAIN:
            return "domain"
        if self.observable_classification == Classification.GENERIC:
            return "email" if _EMAIL.fullmatch(self.observable_name) else "username"
        raise AnalyzerConfigurationException(
            f"Invalid observable type {self.observable_classification} for DarkRadar: domain or generic only"
        )

    def run(self):
        headers = {"User-Agent": "IntelOwl"}
        if self._api_key_name:
            headers["x-api-key"] = self._api_key_name
        params = {"searchType": self._search_type(), "searchValue": self.observable_name}
        try:
            response = requests.get(self.url, params=params, headers=headers, timeout=60)
        except requests.RequestException as e:
            raise AnalyzerRunException(e)

        try:
            result = response.json()
        except ValueError:
            result = None

        if response.status_code != 200 or not isinstance(result, dict) or not result.get("success"):
            message = result.get("message") if isinstance(result, dict) else response.text[:200]
            raise AnalyzerRunException(f"Dark Radar answered HTTP {response.status_code}: {message}")

        return result.get("data") or {}
