# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.
import logging

import requests

from api_app.analyzers_manager import classes
from api_app.analyzers_manager.exceptions import AnalyzerRunException

logger = logging.getLogger(__name__)


class SpurUs(classes.ObservableAnalyzer):
    """
    Wrapper for https://spur.us IP context and anonymization lookup API.
    """

    url: str = "https://api.spur.us/v1"
    timeout: int = 10

    def update(self) -> bool:
        return True

    def run(self):
        endpoint = f"{self.url.rstrip('/')}/{self.observable_name}"
        headers = {}
        if getattr(self, "_api_key", None):
            headers["Token"] = self._api_key

        logger.info(f"Querying SPUR API for observable: {self.observable_name}")

        try:
            response = requests.get(endpoint, headers=headers, timeout=self.timeout)
            response.raise_for_status()
            payload = response.json()
        except requests.RequestException as exc:
            raise AnalyzerRunException(f"Request to SPUR failed: {exc}") from exc
        except ValueError as exc:
            raise AnalyzerRunException(f"Invalid JSON response from SPUR: {exc}") from exc

        if not isinstance(payload, dict):
            raise AnalyzerRunException(f"Unexpected payload from SPUR for {self.observable_name}")

        return payload
