# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

import json

from rest_framework import serializers

from api_app.analyzers_manager.models import AnalyzerReport
from api_app.models import Job

from .base import ToolResultSerializer

_REPORT_CHAR_BUDGET = 6_000
_MAX_REPORT_DEPTH = 8
_REPORT_NESTING_INDENT = 8
_TRUNCATED_VALUE = "[truncated]"


def _json_size(value) -> int:
    serialized = json.dumps(value, indent=2)
    return len(serialized) + _REPORT_NESTING_INDENT * serialized.count("\n")


def _truncate_string(value: str, budget: int) -> tuple[str | None, bool]:
    if budget < _json_size(""):
        return None, True

    low, high = 0, len(value)
    result = ""
    while low <= high:
        middle = (low + high) // 2
        candidate = value[:middle] + _TRUNCATED_VALUE
        if _json_size(candidate) <= budget:
            result = candidate
            low = middle + 1
        else:
            high = middle - 1
    return result, True


def _compact_json_value(value, budget: int, depth: int = 0):
    if depth >= _MAX_REPORT_DEPTH:
        marker = _TRUNCATED_VALUE
        return (marker if _json_size(marker) <= budget else None), True

    if isinstance(value, str):
        if len(value) <= budget and _json_size(value) <= budget:
            return value, False
        return _truncate_string(value, budget)

    if isinstance(value, dict):
        if budget < _json_size({}):
            return None, True
        compacted = {}
        truncated = False
        for key, item in value.items():
            available = budget - _json_size(compacted) - _json_size(key) - 8
            if available <= 0:
                return compacted, True
            compact_item, item_truncated = _compact_json_value(item, available, depth + 1)
            candidate = {**compacted, key: compact_item}
            candidate_size = _json_size(candidate)
            while candidate_size > budget and available > 0:
                available -= candidate_size - budget
                compact_item, item_truncated = _compact_json_value(item, available, depth + 1)
                candidate = {**compacted, key: compact_item}
                candidate_size = _json_size(candidate)
            if candidate_size > budget:
                return compacted, True
            compacted = candidate
            truncated = truncated or item_truncated or compact_item != item
        return compacted, truncated

    if isinstance(value, list):
        if budget < _json_size([]):
            return None, True
        compacted = []
        truncated = False
        for item in value:
            available = budget - _json_size(compacted) - 8
            if available <= 0:
                return compacted, True
            compact_item, item_truncated = _compact_json_value(item, available, depth + 1)
            candidate = [*compacted, compact_item]
            candidate_size = _json_size(candidate)
            while candidate_size > budget and available > 0:
                available -= candidate_size - budget
                compact_item, item_truncated = _compact_json_value(item, available, depth + 1)
                candidate = [*compacted, compact_item]
                candidate_size = _json_size(candidate)
            if candidate_size > budget:
                return compacted, True
            compacted = candidate
            truncated = truncated or item_truncated or compact_item != item
        return compacted, truncated

    if _json_size(value) <= budget:
        return value, False
    return None, True


class AnalyzerReportListSerializer(serializers.ListSerializer):
    def to_representation(self, data):
        reports = list(data.all() if hasattr(data, "all") else data)
        remaining = _REPORT_CHAR_BUDGET
        serialized_reports = []

        for index, report in enumerate(reports):
            budget = remaining // (len(reports) - index)
            context = {**self.child.context, "_report_char_budget": budget}
            serializer = self.child.__class__(context=context)
            serialized = serializer.to_representation(report)
            serialized_reports.append(serialized)
            remaining = max(0, remaining - _json_size(serialized["report"]))

        return serialized_reports


class AnalyzerReportToolSerializer(serializers.ModelSerializer):
    """Compact analyzer-report view used inside JobDetailToolSerializer."""

    name = serializers.CharField(source="config.name", read_only=True)
    report = serializers.SerializerMethodField()
    truncated = serializers.SerializerMethodField()

    class Meta:
        model = AnalyzerReport
        fields = ["name", "status", "report", "truncated"]
        list_serializer_class = AnalyzerReportListSerializer

    def get_report(self, obj: AnalyzerReport):
        return self._get_compacted_report(obj)[0]

    def get_truncated(self, obj: AnalyzerReport) -> bool:
        return self._get_compacted_report(obj)[1]

    def _get_compacted_report(self, obj: AnalyzerReport):
        if "_compacted_report" not in self.context:
            report = obj.report
            truncated = False
            if not isinstance(report, dict):
                report = str(report)
                if len(report) > 500:
                    report = report[:500]
                    truncated = True
            report, report_truncated = _compact_json_value(
                report, self.context.get("_report_char_budget", _REPORT_CHAR_BUDGET)
            )
            self.context["_compacted_report"] = (report, truncated or report_truncated)
        return self.context["_compacted_report"]


class JobToolSerializer(serializers.ModelSerializer):
    """Compact, LLM-facing Job view for search results (no user/PII fields)."""

    observable_name = serializers.CharField(source="analyzable.name", read_only=True)
    observable_classification = serializers.CharField(source="analyzable.classification", read_only=True)
    md5 = serializers.CharField(source="analyzable.md5", read_only=True)
    analyzers_to_execute = serializers.SlugRelatedField(slug_field="name", many=True, read_only=True)

    class Meta:
        model = Job
        fields = [
            "id",
            "observable_name",
            "observable_classification",
            "md5",
            "status",
            "tlp",
            "received_request_time",
            "finished_analysis_time",
            "analyzers_to_execute",
        ]


class JobDetailToolSerializer(JobToolSerializer):
    """Full Job view for get_job_details: adds tags, analyzer reports and errors/warnings."""

    tags = serializers.SlugRelatedField(slug_field="label", many=True, read_only=True)
    # output key stays `analyzer_reports` (like the public JobSerializer); the actual
    # reverse relation is `analyzerreports`.
    analyzer_reports = AnalyzerReportToolSerializer(many=True, read_only=True, source="analyzerreports")

    class Meta(JobToolSerializer.Meta):
        fields = JobToolSerializer.Meta.fields + [
            "process_time",
            "tags",
            "errors",
            "warnings",
            "analyzer_reports",
        ]


class SearchJobsResultSerializer(ToolResultSerializer):
    jobs = JobToolSerializer(many=True)


class JobDetailResultSerializer(ToolResultSerializer):
    job = JobDetailToolSerializer(allow_null=True)


class AnalyzerVerdictSerializer(serializers.Serializer):
    """One analyzer's own evaluation, read from the DataModel its report produced."""

    name = serializers.CharField(read_only=True)
    evaluation = serializers.CharField(read_only=True)
    reliability = serializers.IntegerField(read_only=True)


class JobVerdictSerializer(serializers.Serializer):
    """IntelOwl's reconciled verdict on a job plus the evidence behind it.

    Mirrors the `JobEvaluation` dataclass (`chatbot_manager/evaluation.py`). `bucket` is the same
    word the DataModel visualizer badge shows; `reason` is set only when there is no verdict, so
    the model can explain the absence instead of inventing one.
    """

    bucket = serializers.CharField(read_only=True)
    evaluation = serializers.CharField(read_only=True, allow_null=True)
    reliability = serializers.IntegerField(read_only=True)
    headline = serializers.CharField(read_only=True)
    analyst_override = serializers.BooleanField(read_only=True)
    reason = serializers.CharField(read_only=True, allow_null=True)
    supporting = AnalyzerVerdictSerializer(many=True, read_only=True)
    contradicting = AnalyzerVerdictSerializer(many=True, read_only=True)
    silent = serializers.ListField(child=serializers.CharField(), read_only=True)
    silent_count = serializers.IntegerField(read_only=True)
    analyzers_considered = serializers.IntegerField(read_only=True)


class SummarizeJobResultSerializer(ToolResultSerializer):
    summary = serializers.CharField(allow_null=True)
    verdict = JobVerdictSerializer(allow_null=True)
