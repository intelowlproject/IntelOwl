# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

import logging
import re
import unicodedata

import requests

from api_app.analyzers_manager.classes import ObservableAnalyzer
from api_app.analyzers_manager.exceptions import (
    AnalyzerConfigurationException,
    AnalyzerRunException,
)

logger = logging.getLogger(__name__)

HAVEIBEENRANSOM = "HaveIBeenRansom"
HAVEIBEENRANSOM_URL = "https://haveibeenransom.com/api/metadata/domain"
# leak_type values of the HaveIBeenRansom metadata endpoint.
HAVEIBEENRANSOM_CATEGORIES = {"ransomware_leak": "ransomware", "traditional_breach": "breach"}

BREACH_HOUSE = "Breach House"
BREACH_HOUSE_URL = "https://breach.house/api/v1/search"
# Sections of the Breach House search, and the category each record gets.
BREACH_HOUSE_CATEGORIES = {
    "ransomware": "ransomware",
    "breaches": "breach",
    "leads": "leads",
    "stealers": "stealer",
}
BREACH_HOUSE_MAX_LIMIT = 200

# Both APIs treat * and ? as wildcards, so only plain domain names are queried.
DOMAIN_REGEX = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")


class DarkEyeProductError(Exception):
    """A product lookup failed. The message is safe to put in the report."""


def _clean(value) -> str:
    """NFKC-normalised single-line string, or "" for values that are not text.

    Some group and source names use styled Unicode characters and irregular spacing.
    """
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return ""
    return " ".join(unicodedata.normalize("NFKC", str(value)).split())


def _bounded(value, default: int, maximum: int = None) -> int:
    try:
        number = max(1, int(value))
    except (TypeError, ValueError):
        return default
    return min(number, maximum) if maximum else number


class DarkEye(ObservableAnalyzer):
    """Look up a domain in DarkEye: HaveIBeenRansom and Breach House.

    One analyzer for both products. Each product has its own optional API key and
    the analyzer queries every product that has one; at least one key is required.
    When one product fails, the records of the other are kept and the failure is
    listed in `errors`. The run only fails when every configured product failed.

    Records are investigation leads: a listing means the domain appears in a
    ransomware leak, a breach or a stealer listing, usually as a victim, not that
    the domain is malicious. No record only means the sources returned nothing.

    Only listing metadata is kept. Leaked content, credentials, proof files,
    leak-site URLs and download links are never read from the responses.
    """

    url: str = "https://haveibeenransom.com"

    max_pages: int = 5
    max_records: int = 100
    limit: int = 25
    _haveibeenransom_api_key: str = ""
    _breachhouse_api_key: str = ""

    @classmethod
    def update(cls) -> bool:
        pass

    @staticmethod
    def _get_json(product: str, url: str, api_key: str, params: dict = None) -> dict:
        try:
            response = requests.get(
                url,
                params=params,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Accept": "application/json",
                    "User-Agent": "IntelOwl",
                },
                timeout=20,
                allow_redirects=False,
            )
        except requests.RequestException:
            # Request exceptions can carry request details: never pass them on.
            raise DarkEyeProductError(f"{product} request failed or timed out.") from None

        if response.status_code in (401, 403):
            raise DarkEyeProductError(f"{product} authentication failed; check its API key.")
        if response.status_code == 429:
            raise DarkEyeProductError(f"{product} quota or rate limit reached; retry later.")
        if response.status_code != 200:
            raise DarkEyeProductError(f"{product} returned HTTP {response.status_code}.")
        try:
            data = response.json()
        except ValueError:
            raise DarkEyeProductError(f"{product} returned invalid JSON.") from None
        if not isinstance(data, dict):
            raise DarkEyeProductError(f"{product} returned an invalid response.")
        return data

    @staticmethod
    def _record(product: str, category: str, item: dict) -> dict:
        website = _clean(item.get("website"))
        return {
            "product": product,
            "category": category,
            "id": _clean(item.get("victim_id") or item.get("id_source") or item.get("id")),
            "title": _clean(item.get("post_title")) or _clean(item.get("name")) or website,
            "website": website,
            "group": _clean(item.get("group_name")),
            "country": _clean(item.get("country")),
            "discovered": _clean(item.get("discovered"))[:10],
        }

    @staticmethod
    def _is_about(record: dict, domain: str) -> bool:
        """True when a Breach House record is about the domain, not just near it.

        The search matches free text. With a website, it must be the domain or one
        of its subdomains. Without one, the domain must stand alone as a hostname
        in the title: not inside notexample.com or example.com.other.org, but
        still as mail.example.com.
        """
        website = record["website"].lower().rstrip(".")
        if website:
            return website == domain or website.endswith("." + domain)
        title = record["title"].lower()
        pattern = rf"(?<![\w-]){re.escape(domain)}(?![\w-]|\.\w)"
        return bool(title) and re.search(pattern, title) is not None

    def _haveibeenransom(self, domain: str, max_pages: int, max_records: int):
        records, seen = [], set()
        for page in range(1, max_pages + 1):
            url = f"{HAVEIBEENRANSOM_URL}/{domain}" + (f"/{page}" if page > 1 else "")
            data = self._get_json(HAVEIBEENRANSOM, url, self._haveibeenransom_api_key)
            for leak in data.get("sources") or []:
                if not isinstance(leak, dict):
                    continue
                # A leak indexed while paging shows up again on the next page.
                leak_id = _clean(leak.get("id_source") or leak.get("id"))
                if not leak_id or leak_id in seen:
                    continue
                seen.add(leak_id)
                leak_type = _clean(leak.get("leak_type"))
                category = HAVEIBEENRANSOM_CATEGORIES.get(leak_type, leak_type or "leak")
                records.append(self._record(HAVEIBEENRANSOM, category, leak))
            if len(records) > max_records:
                return records[:max_records], True
            # A page can be short or empty and still have a next one.
            if not data.get("has_next"):
                return records, False
            if len(records) == max_records:
                return records, True
        return records, True

    def _breach_house(self, domain: str, limit: int, max_records: int):
        data = self._get_json(
            BREACH_HOUSE,
            BREACH_HOUSE_URL,
            self._breachhouse_api_key,
            params={"q": domain, "limit": limit},
        )
        records, truncated = [], False
        for section_name, category in BREACH_HOUSE_CATEGORIES.items():
            section = data.get(section_name)
            if not isinstance(section, dict) or not isinstance(section.get("results"), list):
                continue
            results, total = section["results"], section.get("total")
            if len(results) >= limit or (isinstance(total, int) and total > len(results)):
                truncated = True
            for item in results:
                if isinstance(item, dict):
                    record = self._record(BREACH_HOUSE, category, item)
                    if self._is_about(record, domain):
                        records.append(record)
        if len(records) > max_records:
            return records[:max_records], True
        return records, truncated

    def _domain(self) -> str:
        value = str(self.observable_name).strip().lower().rstrip(".")
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            pass
        if not DOMAIN_REGEX.match(value) or value.rsplit(".", 1)[-1].isdigit():
            raise AnalyzerRunException(f"{self.observable_name} is not a plain domain name")
        return value

    def run(self):
        max_pages = _bounded(self.max_pages, 5)
        max_records = _bounded(self.max_records, 100)
        limit = _bounded(self.limit, 25, BREACH_HOUSE_MAX_LIMIT)

        lookups = []
        if self._haveibeenransom_api_key:
            lookups.append((HAVEIBEENRANSOM, lambda d: self._haveibeenransom(d, max_pages, max_records)))
        if self._breachhouse_api_key:
            lookups.append((BREACH_HOUSE, lambda d: self._breach_house(d, limit, max_records)))
        if not lookups:
            raise AnalyzerConfigurationException(
                "Configure haveibeenransom_api_key or breachhouse_api_key to use this analyzer."
            )

        domain = self._domain()
        records, answered, errors, truncated = [], [], [], False
        for product, lookup in lookups:
            try:
                product_records, product_truncated = lookup(domain)
            except DarkEyeProductError as e:
                logger.warning(f"{self.__repr__()} -> {e}")
                errors.append({"product": product, "error": str(e)})
                continue
            answered.append(product)
            records.extend(product_records)
            truncated = truncated or product_truncated

        if not answered:
            # An empty report would read as "nothing found" when nothing was answered.
            raise AnalyzerRunException(" ".join(error["error"] for error in errors))

        counts_by_product = dict.fromkeys(answered, 0)
        counts_by_category = {}
        for record in records:
            counts_by_product[record["product"]] += 1
            counts_by_category[record["category"]] = counts_by_category.get(record["category"], 0) + 1

        return {
            "observable": domain,
            "found": bool(records),
            "count": len(records),
            "products": answered,
            "counts_by_product": counts_by_product,
            "counts_by_category": counts_by_category,
            "truncated": truncated,
            "errors": errors,
            "records": records,
        }

    # A listing says the domain was exposed, usually as a victim: it is not an
    # evaluation of the domain, so the data model carries no evaluation, only the
    # counts in additional_info, and only when something was found.
    def _do_create_data_model(self) -> bool:
        return super()._do_create_data_model() and bool(self.report.report.get("found"))

    def _update_data_model(self, data_model) -> None:
        super()._update_data_model(data_model)
        report = self.report.report
        data_model.additional_info = {
            "darkeye": {
                "count": report.get("count"),
                "truncated": report.get("truncated"),
                "counts_by_product": report.get("counts_by_product"),
                "counts_by_category": report.get("counts_by_category"),
            }
        }
