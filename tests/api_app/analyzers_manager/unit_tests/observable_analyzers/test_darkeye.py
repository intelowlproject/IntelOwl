# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

"""Unit tests for the DarkEye observable analyzer."""

from unittest.mock import patch

import requests

from api_app.analyzers_manager.classes import ObservableAnalyzer
from api_app.analyzers_manager.exceptions import (
    AnalyzerConfigurationException,
    AnalyzerRunException,
)
from api_app.analyzers_manager.observable_analyzers.darkeye import (
    BREACH_HOUSE_URL,
    HAVEIBEENRANSOM_URL,
    DarkEye,
)
from api_app.choices import Classification
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse

HIBR_KEY = "hibr-test-key"
BH_KEY = "bh-test-key"


# Shapes follow live responses of both APIs for example.com (2026-11-24); every
# value is synthetic.
def hibr_leak(number, leak_type="traditional_breach", **fields):
    leak = {
        "id": f"src-{number}",
        "id_source": f"src-{number}",
        "leak_type": leak_type,
        "post_title": f"Leak {number}",
        "post_url": "http://leak-site.onion/post",
        "description": "Leaked content description",
        "group_name": "Group",
        "country": "US",
        "website": "",
        "discovered": "2026-10-01 12:00:00",
        "indexed": "2026-10-02 08:00:00",
        "Identities Found": 12,
    }
    leak.update(fields)
    return leak


def hibr_page(leaks, page=1, has_next=False):
    return {
        "search_term": "example.com",
        "field_searched": ["domain"],
        "page": page,
        "page_size": 20,
        "has_next": has_next,
        "has_previous": page > 1,
        "next_page": page + 1 if has_next else None,
        "previous_page": page - 1 if page > 1 else None,
        "count": len(leaks),
        "total_sources": 42,
        "total_pages": 3,
        "is_complete": True,
        "has_new": False,
        "sources": leaks,
    }


def bh_item(victim_id, website="example.com", **fields):
    item = {
        "id": 1,
        "victim_id": victim_id,
        "post_title": f"Victim {victim_id}",
        "post_url": "http://leak-site.onion/victim",
        "website": website,
        "group_name": "Group",
        "country": "ES",
        "discovered": "2026-11-01 10:00:00",
        "description": "Victim description",
        "hibr": {"indexed": False},
    }
    item.update(fields)
    return item


def bh_search(ransomware=(), breaches=(), leads=(), stealers=(), totals=None):
    totals = totals or {}
    sections = {"ransomware": ransomware, "breaches": breaches, "leads": leads, "stealers": stealers}
    return {
        name: {"results": list(results), "total": totals.get(name, len(results))}
        for name, results in sections.items()
    }


def router(hibr_pages=None, bh=None, hibr_status=200, bh_status=200):
    """requests.get side effect answering each product from its own fixture."""
    hibr_pages = hibr_pages or {1: hibr_page([])}
    bh = bh if bh is not None else bh_search()

    def get(url, params=None, headers=None, timeout=None, allow_redirects=True):
        if url.startswith(BREACH_HOUSE_URL):
            return MockUpResponse(bh, bh_status)
        page = int(url.rsplit("/", 1)[1]) if url.count("/") > 6 else 1
        return MockUpResponse(hibr_pages.get(page, hibr_page([], page)), hibr_status)

    return get


class DarkEyeTestCase(BaseAnalyzerTest):
    analyzer_class = DarkEye

    @staticmethod
    def get_mocked_response():
        return patch(
            "requests.get",
            side_effect=router(
                {1: hibr_page([hibr_leak(1), hibr_leak(2, "ransomware_leak")])},
                bh_search(ransomware=[bh_item("v1")]),
            ),
        )

    @classmethod
    def get_extra_config(cls) -> dict:
        return {"_haveibeenransom_api_key": HIBR_KEY, "_breachhouse_api_key": BH_KEY}

    # The base class only asserts that a run returns a non-empty object. These
    # cover the requests, the report and the data model.

    @staticmethod
    def _analyzer(observable_name="example.com", hibr_key=HIBR_KEY, bh_key=BH_KEY, **params):
        analyzer = DarkEye(config={})
        analyzer.observable_name = observable_name
        analyzer.observable_classification = Classification.DOMAIN
        analyzer._haveibeenransom_api_key = hibr_key
        analyzer._breachhouse_api_key = bh_key
        for name, value in params.items():
            setattr(analyzer, name, value)
        return analyzer

    def test_both_products_in_one_report(self):
        get = router(
            {1: hibr_page([hibr_leak(1), hibr_leak(2, "ransomware_leak")])},
            bh_search(
                ransomware=[bh_item("v1")], stealers=[bh_item("s1", post_title="", name="example.com")]
            ),
        )
        with patch("requests.get", side_effect=get) as mock_get:
            report = self._analyzer().run()
        self.assertEqual(report["count"], 4)
        self.assertTrue(report["found"])
        self.assertEqual(report["products"], ["HaveIBeenRansom", "Breach House"])
        self.assertEqual(report["counts_by_product"], {"HaveIBeenRansom": 2, "Breach House": 2})
        self.assertEqual(report["counts_by_category"], {"breach": 1, "ransomware": 2, "stealer": 1})
        self.assertFalse(report["truncated"])
        self.assertEqual(report["errors"], [])
        self.assertEqual(
            report["records"][0],
            {
                "product": "HaveIBeenRansom",
                "category": "breach",
                "id": "src-1",
                "title": "Leak 1",
                "website": "",
                "group": "Group",
                "country": "US",
                "discovered": "2026-10-01",
            },
        )
        self.assertEqual(report["records"][3]["title"], "example.com")
        urls = [call.args[0] for call in mock_get.call_args_list]
        self.assertEqual(urls, [f"{HAVEIBEENRANSOM_URL}/example.com", BREACH_HOUSE_URL])
        self.assertEqual(mock_get.call_args.kwargs["params"], {"q": "example.com", "limit": 25})
        self.assertFalse(mock_get.call_args.kwargs["allow_redirects"])

    def test_each_product_gets_its_own_key(self):
        with patch("requests.get", side_effect=router()) as mock_get:
            self._analyzer().run()
        keys = [call.kwargs["headers"]["Authorization"] for call in mock_get.call_args_list]
        self.assertEqual(keys, [f"Bearer {HIBR_KEY}", f"Bearer {BH_KEY}"])

    def test_only_products_with_a_key_are_queried(self):
        with patch("requests.get", side_effect=router()) as mock_get:
            report = self._analyzer(bh_key="").run()
        self.assertEqual(report["products"], ["HaveIBeenRansom"])
        self.assertEqual(mock_get.call_count, 1)

        with patch("requests.get", side_effect=router()) as mock_get:
            report = self._analyzer(hibr_key=None).run()
        self.assertEqual(report["products"], ["Breach House"])
        self.assertEqual(mock_get.call_args.args[0], BREACH_HOUSE_URL)

    @patch("requests.get")
    def test_no_key_raises_without_requests(self, mock_get):
        with self.assertRaises(AnalyzerConfigurationException):
            self._analyzer(hibr_key="", bh_key=None).run()
        mock_get.assert_not_called()

    def test_hibr_pagination_and_duplicates(self):
        pages = {
            1: hibr_page([hibr_leak(1), hibr_leak(2)], 1, has_next=True),
            # a leak indexed while paging is repeated, and a page can be empty
            2: hibr_page([hibr_leak(2), hibr_leak(3)], 2, has_next=True),
            3: hibr_page([], 3, has_next=True),
            4: hibr_page([hibr_leak(4)], 4, has_next=False),
        }
        with patch("requests.get", side_effect=router(pages)) as mock_get:
            report = self._analyzer(bh_key="").run()
        self.assertEqual([r["id"] for r in report["records"]], ["src-1", "src-2", "src-3", "src-4"])
        self.assertFalse(report["truncated"])
        self.assertEqual(mock_get.call_args_list[1].args[0], f"{HAVEIBEENRANSOM_URL}/example.com/2")
        self.assertEqual(mock_get.call_count, 4)

    def test_hibr_max_pages_truncates(self):
        pages = {page: hibr_page([hibr_leak(page)], page, has_next=True) for page in range(1, 10)}
        with patch("requests.get", side_effect=router(pages)) as mock_get:
            report = self._analyzer(bh_key="", max_pages=2).run()
        self.assertEqual(mock_get.call_count, 2)
        self.assertEqual(report["count"], 2)
        self.assertTrue(report["truncated"])

    def test_max_records_caps_and_stops_paging(self):
        pages = {
            page: hibr_page([hibr_leak(f"{page}-{i}") for i in range(3)], page, True) for page in (1, 2, 3)
        }
        with patch("requests.get", side_effect=router(pages)) as mock_get:
            report = self._analyzer(bh_key="", max_records=4).run()
        self.assertEqual(report["count"], 4)
        self.assertTrue(report["truncated"])
        self.assertEqual(mock_get.call_count, 2)

    def test_unknown_leak_type_is_kept(self):
        page = hibr_page([hibr_leak(1, "combolist"), hibr_leak(2, "")])
        with patch("requests.get", side_effect=router({1: page})):
            report = self._analyzer(bh_key="").run()
        self.assertEqual([r["category"] for r in report["records"]], ["combolist", "leak"])

    def test_breach_house_keeps_only_records_about_the_domain(self):
        items = [
            bh_item("a", "example.com"),
            bh_item("b", "mail.example.com"),
            bh_item("c", "notexample.com"),
            bh_item("d", "example.com.evil.net"),
            bh_item("e", "", post_title="Mentions example.com in text"),
            bh_item("f", "", post_title="notexample.com only"),
            bh_item("g", "", post_title="see example.com.other.org"),
            bh_item("h", "", post_title="mail.example.com leak"),
            bh_item("i", "", post_title=""),
            bh_item("j", "WWW.EXAMPLE.COM.", post_title="Upper case"),
        ]
        with patch("requests.get", side_effect=router(bh=bh_search(breaches=items))):
            report = self._analyzer(hibr_key="").run()
        self.assertEqual([r["id"] for r in report["records"]], ["a", "b", "e", "h", "j"])
        self.assertEqual({r["category"] for r in report["records"]}, {"breach"})

    def test_breach_house_truncation(self):
        with patch(
            "requests.get",
            side_effect=router(bh=bh_search(ransomware=[bh_item("a")], totals={"ransomware": 99})),
        ):
            self.assertTrue(self._analyzer(hibr_key="").run()["truncated"])
        full = bh_search(leads=[bh_item(str(i)) for i in range(3)])
        with patch("requests.get", side_effect=router(bh=full)):
            self.assertTrue(self._analyzer(hibr_key="", limit=3).run()["truncated"])

    def test_breach_house_limit_is_bounded(self):
        for value, expected in ((1000, 200), (0, 1), ("x", 25)):
            with patch("requests.get", side_effect=router()) as mock_get:
                self._analyzer(hibr_key="", limit=value).run()
            self.assertEqual(mock_get.call_args.kwargs["params"]["limit"], expected)

    def test_one_failing_product_keeps_the_other(self):
        for status, message in (
            (401, "authentication failed"),
            (403, "authentication failed"),
            (429, "rate limit"),
            (500, "HTTP 500"),
        ):
            get = router(
                {1: hibr_page([hibr_leak(1)])},
                bh_search(ransomware=[bh_item("a")]),
                bh_status=status,
            )
            with patch("requests.get", side_effect=get):
                report = self._analyzer().run()
            self.assertEqual(report["products"], ["HaveIBeenRansom"])
            self.assertEqual(report["count"], 1)
            self.assertEqual(report["errors"][0]["product"], "Breach House")
            self.assertIn(message, report["errors"][0]["error"])

        get = router(bh=bh_search(ransomware=[bh_item("a")]), hibr_status=503)
        with patch("requests.get", side_effect=get):
            report = self._analyzer().run()
        self.assertEqual(report["products"], ["Breach House"])
        self.assertEqual(
            report["errors"], [{"product": "HaveIBeenRansom", "error": "HaveIBeenRansom returned HTTP 503."}]
        )
        self.assertEqual(report["counts_by_product"], {"Breach House": 1})

    def test_every_product_failing_raises(self):
        with (
            patch("requests.get", side_effect=router(hibr_status=500, bh_status=401)),
            self.assertRaisesRegex(AnalyzerRunException, "HaveIBeenRansom returned HTTP 500"),
        ):
            self._analyzer().run()

    def test_request_errors_never_leak_details(self):
        error = requests.ConnectionError(f"failed with Authorization: Bearer {HIBR_KEY}")
        with patch("requests.get", side_effect=error), self.assertRaises(AnalyzerRunException) as raised:
            self._analyzer(bh_key="").run()
        self.assertNotIn(HIBR_KEY, str(raised.exception))
        self.assertIn("request failed or timed out", str(raised.exception))

    def test_invalid_json_and_non_object(self):
        bad_json = MockUpResponse(None, 200)
        bad_json.json = lambda: (_ for _ in ()).throw(ValueError("no json"))
        with (
            patch("requests.get", return_value=bad_json),
            self.assertRaisesRegex(AnalyzerRunException, "invalid JSON"),
        ):
            self._analyzer(bh_key="").run()
        with (
            patch("requests.get", return_value=MockUpResponse(["not", "an", "object"], 200)),
            self.assertRaisesRegex(AnalyzerRunException, "invalid response"),
        ):
            self._analyzer(bh_key="").run()

    def test_malformed_items_are_skipped(self):
        page = hibr_page(["x", None, {"no": "id"}, hibr_leak(1)])
        bh = {"ransomware": {"results": ["x", bh_item("a")], "total": 2}, "breaches": "oops", "leads": None}
        with patch("requests.get", side_effect=router({1: page}, bh)):
            report = self._analyzer().run()
        self.assertEqual([r["id"] for r in report["records"]], ["src-1", "a"])

    def test_domain_is_normalised(self):
        with patch("requests.get", side_effect=router()) as mock_get:
            report = self._analyzer(" Example.COM. ", bh_key="").run()
        self.assertEqual(report["observable"], "example.com")
        self.assertEqual(mock_get.call_args.args[0], f"{HAVEIBEENRANSOM_URL}/example.com")

        with patch("requests.get", side_effect=router()) as mock_get:
            self._analyzer("bücher.de", bh_key="").run()
        self.assertEqual(mock_get.call_args.args[0], f"{HAVEIBEENRANSOM_URL}/xn--bcher-kva.de")

    @patch("requests.get")
    def test_wildcards_and_ips_are_not_queried(self, mock_get):
        for value in ("*.example.com", "exa?ple.com", "1.2.3.4", "localhost", "https://example.com/x"):
            with self.subTest(value=value), self.assertRaises(AnalyzerRunException):
                self._analyzer(value).run()
        mock_get.assert_not_called()

    def test_keys_and_leaked_content_are_not_in_the_report(self):
        get = router(
            {1: hibr_page([hibr_leak(1)])},
            bh_search(ransomware=[bh_item("a")]),
        )
        with patch("requests.get", side_effect=get):
            report = str(self._analyzer().run())
        for value in (HIBR_KEY, BH_KEY, "leak-site.onion", "Leaked content description", "Identities"):
            self.assertNotIn(value, report)

    def test_styled_names_are_cleaned(self):
        page = hibr_page([hibr_leak(1, group_name="𝐆𝐫𝐨𝐮𝐩\n  name", post_title=True)])
        with patch("requests.get", side_effect=router({1: page})):
            record = self._analyzer(bh_key="").run()["records"][0]
        self.assertEqual(record["group"], "Group name")
        self.assertEqual(record["title"], "")

    # --- data model -------------------------------------------------------

    class _Report:
        def __init__(self, report):
            self.report = report

    class _DataModel:
        def __init__(self):
            self.evaluation = None
            self.additional_info = {}

    def _creates(self, report):
        analyzer = self._analyzer()
        analyzer.report = self._Report(report)
        with patch.object(ObservableAnalyzer, "_do_create_data_model", lambda *a, **k: True):
            return analyzer._do_create_data_model()

    def test_nothing_found_creates_no_data_model(self):
        self.assertFalse(self._creates({"found": False, "count": 0}))

    def test_records_give_counts_and_no_evaluation(self):
        report = {
            "found": True,
            "count": 3,
            "truncated": True,
            "counts_by_product": {"HaveIBeenRansom": 2, "Breach House": 1},
            "counts_by_category": {"breach": 2, "ransomware": 1},
        }
        self.assertTrue(self._creates(report))
        analyzer = self._analyzer()
        analyzer.report = self._Report(report)
        data_model = self._DataModel()
        with patch.object(ObservableAnalyzer, "_update_data_model", lambda *a, **k: None):
            analyzer._update_data_model(data_model)
        self.assertIsNone(data_model.evaluation, "a listing is not a verdict on the domain")
        self.assertEqual(data_model.additional_info["darkeye"]["count"], 3)
        self.assertTrue(data_model.additional_info["darkeye"]["truncated"])
        self.assertEqual(
            data_model.additional_info["darkeye"]["counts_by_category"], {"breach": 2, "ransomware": 1}
        )
