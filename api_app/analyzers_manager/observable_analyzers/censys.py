# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

import requests

from api_app.analyzers_manager import classes
from api_app.analyzers_manager.exceptions import AnalyzerRunException


class Censys(classes.ObservableAnalyzer):
    """
    Censys Platform API analyzer class. Analyzes IP addresses.

    Uses the v3 Platform API: https://docs.censys.com/reference/get-started
    Requests are authenticated with a Personal Access Token, created at
    https://app.censys.io/account/personal-access-tokens
    """

    def update(self):
        pass

    url = "https://api.platform.censys.io/v3/global"

    censys_analysis: str
    # Censys Platform Personal Access Token (v3). The only credential v3 accepts.
    _api_token: str = ""
    # Organizations are billed through this id; without it requests fall back to
    # the Free account wallet. Non-secret parameters are injected under their
    # bare name (api_app/classes.py), so no leading underscore here.
    organization_id: str = ""
    # Legacy Search API credentials, optional, kept so existing configurations
    # keep loading.
    _api_id_name: str = ""
    _api_secret_name: str = ""

    def run(self):
        if self.censys_analysis == "search":
            uri = f"/asset/host/{self.observable_name}"
        else:
            raise AnalyzerRunException(
                f"not supported observable type {self.observable_classification}. Supported is IP."
            )

        # the vendor media type pins the v3 host schema version
        headers = {"Accept": "application/vnd.censys.api.v3.host.v1+json"}
        if self.organization_id:
            headers["X-Organization-ID"] = self.organization_id
        if self._api_token:
            headers["Authorization"] = f"Bearer {self._api_token}"
            response = requests.get(self.url + uri, headers=headers)
        else:
            # no token configured: send the legacy pair, so a 401 points at the
            # missing token instead of at a malformed request
            response = requests.get(
                self.url + uri,
                auth=(self._api_id_name, self._api_secret_name),
                headers=headers,
            )
        response.raise_for_status()

        return response.json()
