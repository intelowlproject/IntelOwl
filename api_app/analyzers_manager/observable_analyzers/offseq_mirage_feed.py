# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

import csv
import ipaddress
import logging
from datetime import timedelta

import requests
from django.db import transaction
from django.utils import timezone

from api_app.analyzers_manager import classes
from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.models import MirageFeedEntry
from api_app.data_model_manager.enums import DataModelTags

logger = logging.getLogger(__name__)

_FEED = "https://feeds.offseq.com/mirage-feed/latest/"
_ATTACKERS = "attackers"
_SCANNERS = "known_scanners"
_INT_FIELDS = ("asn", "sensors", "networks", "hits", "confidence")
_LIST_FIELDS = ("services", "tags", "cves", "attack")
# shared addresses as defined by the feed's generator (common.shared_address), capped like its STIX confidence
_SHARED_TAGS = {"cgnat"}
_VPN_ONLY_TAGS = {"vpn-bruteforce", "web-exploit", "web-scan"}
_VPN_ONLY_ATTACK = {"T1110", "T1190", "T1595"}
_SHARED_CONFIDENCE = 50


class OffSeqMirageFeed(classes.ObservableAnalyzer):
    url = _FEED + "attackers-7d.csv"
    scanner_urls = (_FEED + "known-scanners-ipv4.txt", _FEED + "known-scanners-ipv6.txt")

    def run(self):
        try:
            ip = ipaddress.ip_address(self.observable_name)
        except ValueError:
            raise AnalyzerRunException(f"Invalid IP address: {self.observable_name}")
        # the feed lists IPv6 sources by /64
        value = str(ip) if ip.version == 4 else str(ipaddress.ip_network(f"{ip}/64", strict=False))

        first = MirageFeedEntry.objects.first()
        if not first or timezone.now() - first.updated_at >= timedelta(days=1):
            if not self.update() and not first:
                raise AnalyzerRunException("Failed to download the Mirage Feed")

        record = MirageFeedEntry.objects.filter(list_name=_ATTACKERS, value=value).first()
        scanners = MirageFeedEntry.objects.filter(list_name=_SCANNERS)
        if ip.version == 4:
            known_scanner = scanners.filter(value=value).exists()
        else:
            # IPv6 scanners can be listed by any prefix of /64 or longer
            networks = scanners.filter(value__contains=":").values_list("value", flat=True)
            known_scanner = any(ip in ipaddress.ip_network(network) for network in networks)
        result = {"found": record is not None, "known_scanner": known_scanner}
        if record:
            result.update(record.details)
        return result

    @classmethod
    def update(cls) -> bool:
        try:
            response = requests.get(cls.url, timeout=60)
            response.raise_for_status()
            entries = [
                MirageFeedEntry(value=row["ip"], list_name=_ATTACKERS, details=cls._parse(row))
                for row in csv.DictReader(response.text.splitlines())
            ]
            for url in cls.scanner_urls:
                response = requests.get(url, timeout=60)
                response.raise_for_status()
                entries += [
                    MirageFeedEntry(value=line.strip(), list_name=_SCANNERS)
                    for line in response.text.splitlines()
                    if line.strip()
                ]
        except (requests.RequestException, KeyError, ValueError) as e:
            logger.exception(f"Mirage Feed failed to update: {e}")
            return False

        if not any(entry.list_name == _ATTACKERS for entry in entries):
            logger.warning("Mirage Feed returned no attacker records, keeping the current data")
            return False

        with transaction.atomic():
            MirageFeedEntry.objects.all().delete()
            MirageFeedEntry.objects.bulk_create(entries, batch_size=1000, ignore_conflicts=True)
        logger.info(f"Updated {len(entries)} MirageFeedEntry entries")
        return True

    @staticmethod
    def _parse(row: dict) -> dict:
        record = {key: value or None for key, value in row.items()}
        for field in _INT_FIELDS:
            if record.get(field):
                record[field] = int(record[field])
        for field in _LIST_FIELDS:
            record[field] = record[field].split(";") if record.get(field) else []
        record["kev"] = record.get("kev") == "true"
        return record

    @staticmethod
    def _shared_address(record: dict) -> bool:
        tags = set(record["tags"])
        vpn_bruteforce_only = (
            "vpn-bruteforce" in tags
            and tags <= _VPN_ONLY_TAGS
            and set(record["attack"]) <= _VPN_ONLY_ATTACK
            and not record["cves"]
        )
        return bool(tags & _SHARED_TAGS) or vpn_bruteforce_only

    def _do_create_data_model(self) -> bool:
        report = self.report.report
        return super()._do_create_data_model() and (report.get("found") or report.get("known_scanner"))

    def _update_data_model(self, data_model) -> None:
        super()._update_data_model(data_model)
        report = self.report.report
        tags = []
        if report.get("known_scanner"):
            tags.append(DataModelTags.SCANNER.value)
        if report.get("found"):
            feed_tags = report["tags"]
            if "tor-exit" in feed_tags:
                tags += [DataModelTags.ANONYMIZER.value, DataModelTags.TOR_EXIT_NODE.value]
            elif "vpn-exit" in feed_tags:
                tags.append(DataModelTags.ANONYMIZER.value)
            else:
                # the feed keeps VPN and Tor exits out of its block lists
                data_model.evaluation = self.EVALUATIONS.MALICIOUS.value
            confidence = report["confidence"]
            if self._shared_address(report):
                confidence = min(confidence, _SHARED_CONFIDENCE)
            data_model.reliability = confidence // 10
            data_model.asn = report["asn"]
            data_model.org_name = (report["as_org"] or "")[:100] or None
            data_model.country_code = report["country"]
            data_model.external_references.append(f"https://feeds.offseq.com/ip/{report['ip']}")
            data_model.additional_info = {
                field: report[field]
                for field in ("first_seen", "last_seen", "services", "tags", "cves", "kev", "attack")
            }
        data_model.tags = tags
