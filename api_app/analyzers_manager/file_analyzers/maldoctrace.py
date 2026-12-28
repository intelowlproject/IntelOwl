# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

import logging

import maldoctrace

from api_app.analyzers_manager.classes import FileAnalyzer
from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.data_model_manager.enums import DataModelEvaluations, DataModelTags

logger = logging.getLogger(__name__)

# Per-step evidence: the bulk of a report, rarely needed next to its findings.
# "iocs" are the single occurrences that "indicators" groups.
_VERBOSE_SECTIONS = ("events", "decoded_strings", "iocs")
# Limit of the elements of BaseDataModel.related_threats
_MAX_THREAT_LENGTH = 100


class MaldocTrace(FileAnalyzer):
    """Emulate the macros and scripts of a document and report what they would run.

    The analysis is local: nothing in the sample is executed and no network
    request is made.
    """

    timeout: int = 120
    additional_passwords: list = []
    verbose: bool = False

    @classmethod
    def update(cls) -> bool:
        """Nothing to update: the tool comes with the Python package."""

    def run(self) -> dict:
        """Analyze the file and return the JSON report of the tool.

        Returns:
            dict: the report, without the per-step evidence unless `verbose` is set.

        Raises:
            AnalyzerRunException: if the tool is missing, fails or answers no report.
        """
        logger.info(f"Running MaldocTrace on {self.filename} (md5: {self.md5}), timeout {self.timeout}s")
        try:
            # The file is stored under its hash, but a script is recognized by
            # its extension too, so it is analyzed under its own name.
            report = maldoctrace.analyze_bytes(
                self.read_file_bytes(),
                name=self._safe_name(),
                timeout=f"{self.timeout}s",
                passwords=self.additional_passwords,
            )
        except (OSError, RuntimeError, ValueError) as e:
            logger.warning(f"MaldocTrace failed on {self.filename} (md5: {self.md5}): {e}")
            raise AnalyzerRunException(f"MaldocTrace failed: {e}") from e

        logger.info(
            f"MaldocTrace {report.get('tool_version')} finished on {self.filename} (md5: {self.md5}): "
            f"verdict {report.get('verdict')}, status {report.get('status')}"
        )
        if not self.verbose:
            _drop_verbose_sections(report)
        return report

    def _safe_name(self) -> str:
        """Return the name of the file with no directory and no special character."""
        name = (self.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
        name = "".join(c if c.isalnum() or c in "._- " else "_" for c in name)
        return name[-100:].strip(" .") or "sample.bin"

    def _do_create_data_model(self) -> bool:
        """Skip "unknown", the verdict of an analysis that could not tell."""
        return super()._do_create_data_model() and self.report.report.get("verdict") != "unknown"

    def _update_data_model(self, data_model) -> None:
        """Map the verdict, the configurations found and the commands to the DataModel."""
        super()._update_data_model(data_model)
        report = self.report.report
        verdict = report.get("verdict")

        # A "clean" verdict means that nothing was found, not that the file is trusted
        if verdict == "malicious":
            data_model.evaluation = DataModelEvaluations.MALICIOUS.value
            data_model.reliability = 8
            data_model.tags = [DataModelTags.MALWARE.value]

        configs = list(_collect(report, "malware_configs"))
        # A "low" confidence names a technique, not a family
        families = [c["family"] for c in configs if c.get("confidence") == "high"]
        if families:
            data_model.malware_family = families[0]
        endpoints = (e.get("url") or e.get("host") for c in configs for e in c.get("endpoints") or [])
        threats = sorted({e for e in endpoints if e and len(e) <= _MAX_THREAT_LENGTH})
        if threats:
            data_model.related_threats = threats

        data_model.file_information = {
            "verdict": verdict,
            "risk_score": report.get("risk_score"),
            "verdict_reasons": report.get("verdict_reasons") or [],
            "commands": _unique(c.get("command_line") for c in _collect(report, "commands")),
            "attack_techniques": sorted(
                {
                    technique
                    for section in ("commands", "static_findings")
                    for item in _collect(report, section)
                    for technique in item.get("attack") or []
                }
            ),
        }


def _reports(report: dict):
    """The report and those of the files found inside, at any depth."""
    yield report
    for child in report.get("children") or []:
        if child.get("report"):
            yield from _reports(child["report"])


def _collect(report: dict, section: str):
    """The items of a section in the report and in those of the files found inside."""
    for r in _reports(report):
        yield from r.get(section) or []


def _unique(values) -> list:
    """The values that are not empty, once each, in order."""
    return list(dict.fromkeys(v for v in values if v))


def _drop_verbose_sections(report: dict) -> None:
    """Remove the per-step evidence from the report, at every level."""
    for r in _reports(report):
        for section in _VERBOSE_SECTIONS:
            r.pop(section, None)
