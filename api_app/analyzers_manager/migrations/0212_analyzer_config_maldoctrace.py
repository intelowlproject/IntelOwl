# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from django.db import migrations
from django.db.models.fields.related_descriptors import (
    ForwardManyToOneDescriptor,
    ForwardOneToOneDescriptor,
    ManyToManyDescriptor,
    ReverseManyToOneDescriptor,
    ReverseOneToOneDescriptor,
)

plugin = {
    "python_module": {
        "health_check_schedule": None,
        "update_schedule": None,
        "module": "maldoctrace.MaldocTrace",
        "base_path": "api_app.analyzers_manager.file_analyzers",
    },
    "name": "MaldocTrace",
    "description": "Emulate the macros and scripts of a document (VBA, Excel 4.0, VBScript, JScript) with [MaldocTrace](https://github.com/debugactiveprocess/MaldocTrace) and report the command it would run, the decoded payloads, static findings, indicators and a verdict. It also reads RTF, OneNote, PDF, shortcuts, emails and archives. The analysis is local: the sample is not executed and no network request is made.",
    "disabled": False,
    "soft_time_limit": 180,
    "routing_key": "default",
    "health_check_status": True,
    "type": "file",
    "docker_based": False,
    "maximum_tlp": "RED",
    "observable_supported": [],
    "supported_filetypes": [
        "application/w-script-file",
        "application/javascript",
        "application/x-javascript",
        "text/javascript",
        "application/x-vbscript",
        "text/x-ms-iqy",
        "application/onenote",
        "application/zip",
        "multipart/x-zip",
        "application/x-zip-compressed",
        "text/rtf",
        "application/rtf",
        "application/pdf",
        "text/html",
        "application/x-mspublisher",
        "application/vnd.ms-excel.addin.macroEnabled",
        "application/vnd.ms-excel.sheet.macroEnabled.12",
        "application/vnd.ms-excel",
        "application/excel",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/xml",
        "text/xml",
        "application/encrypted",
        "text/plain",
        "text/csv",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/msword",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.ms-powerpoint",
        "application/vnd.ms-office",
        "application/vnd.ms-outlook",
        "message/rfc822",
        "application/x-ms-shortcut",
    ],
    "run_hash": False,
    "run_hash_type": "",
    "not_supported_filetypes": [],
    "mapping_data_model": {},
    "model": "analyzers_manager.AnalyzerConfig",
}

params = [
    {
        "python_module": {
            "module": "maldoctrace.MaldocTrace",
            "base_path": "api_app.analyzers_manager.file_analyzers",
        },
        "name": "timeout",
        "type": "int",
        "description": "Time limit of the emulation, in seconds.",
        "is_secret": False,
        "required": False,
    },
    {
        "python_module": {
            "module": "maldoctrace.MaldocTrace",
            "base_path": "api_app.analyzers_manager.file_analyzers",
        },
        "name": "additional_passwords",
        "type": "list",
        "description": "Passwords to try on encrypted documents and archives, besides the common ones.",
        "is_secret": False,
        "required": False,
    },
    {
        "python_module": {
            "module": "maldoctrace.MaldocTrace",
            "base_path": "api_app.analyzers_manager.file_analyzers",
        },
        "name": "verbose",
        "type": "bool",
        "description": "Keep the whole report: every simulated operation, reconstructed string and indicator occurrence.",
        "is_secret": False,
        "required": False,
    },
]

values = [
    {
        "parameter": {
            "python_module": {
                "module": "maldoctrace.MaldocTrace",
                "base_path": "api_app.analyzers_manager.file_analyzers",
            },
            "name": "timeout",
            "type": "int",
            "description": "Time limit of the emulation, in seconds.",
            "is_secret": False,
            "required": False,
        },
        "analyzer_config": "MaldocTrace",
        "connector_config": None,
        "visualizer_config": None,
        "ingestor_config": None,
        "pivot_config": None,
        "for_organization": False,
        "value": 120,
        "updated_at": "2026-12-19T20:00:00.000000Z",
        "owner": None,
    },
    {
        "parameter": {
            "python_module": {
                "module": "maldoctrace.MaldocTrace",
                "base_path": "api_app.analyzers_manager.file_analyzers",
            },
            "name": "additional_passwords",
            "type": "list",
            "description": "Passwords to try on encrypted documents and archives, besides the common ones.",
            "is_secret": False,
            "required": False,
        },
        "analyzer_config": "MaldocTrace",
        "connector_config": None,
        "visualizer_config": None,
        "ingestor_config": None,
        "pivot_config": None,
        "for_organization": False,
        "value": [],
        "updated_at": "2026-12-19T20:00:00.000000Z",
        "owner": None,
    },
    {
        "parameter": {
            "python_module": {
                "module": "maldoctrace.MaldocTrace",
                "base_path": "api_app.analyzers_manager.file_analyzers",
            },
            "name": "verbose",
            "type": "bool",
            "description": "Keep the whole report: every simulated operation, reconstructed string and indicator occurrence.",
            "is_secret": False,
            "required": False,
        },
        "analyzer_config": "MaldocTrace",
        "connector_config": None,
        "visualizer_config": None,
        "ingestor_config": None,
        "pivot_config": None,
        "for_organization": False,
        "value": False,
        "updated_at": "2026-12-19T20:00:00.000000Z",
        "owner": None,
    },
]


def _get_real_obj(Model, field, value):
    def _get_obj(Model, other_model, value):
        if isinstance(value, dict):
            real_vals = {}
            for key, real_val in value.items():
                real_vals[key] = _get_real_obj(other_model, key, real_val)
            value = other_model.objects.get_or_create(**real_vals)[0]
        # it is just the primary key serialized
        else:
            if isinstance(value, int):
                if Model.__name__ == "PluginConfig":
                    value = other_model.objects.get(name=plugin["name"])
                else:
                    value = other_model.objects.get(pk=value)
            else:
                value = other_model.objects.get(name=value)
        return value

    if (
        type(getattr(Model, field))
        in [
            ForwardManyToOneDescriptor,
            ReverseManyToOneDescriptor,
            ReverseOneToOneDescriptor,
            ForwardOneToOneDescriptor,
        ]
        and value
    ):
        other_model = getattr(Model, field).get_queryset().model
        value = _get_obj(Model, other_model, value)
    elif type(getattr(Model, field)) in [ManyToManyDescriptor] and value:
        other_model = getattr(Model, field).rel.model
        value = [_get_obj(Model, other_model, val) for val in value]
    return value


def _create_object(Model, data):
    mtm, no_mtm = {}, {}
    for field, value in data.items():
        value = _get_real_obj(Model, field, value)
        if type(getattr(Model, field)) is ManyToManyDescriptor:
            mtm[field] = value
        else:
            no_mtm[field] = value
    try:
        o = Model.objects.get(**no_mtm)
    except Model.DoesNotExist:
        o = Model(**no_mtm)
        o.full_clean()
        o.save()
        for field, value in mtm.items():
            attribute = getattr(o, field)
            if value is not None:
                attribute.set(value)
        return False
    return True


def migrate(apps, schema_editor):
    Parameter = apps.get_model("api_app", "Parameter")
    PluginConfig = apps.get_model("api_app", "PluginConfig")
    plugin_data = dict(plugin)
    python_path = plugin_data.pop("model")
    Model = apps.get_model(*python_path.split("."))
    if not Model.objects.filter(name=plugin_data["name"]).exists():
        exists = _create_object(Model, plugin_data)
        if not exists:
            for param in params:
                _create_object(Parameter, param)
            for value in values:
                _create_object(PluginConfig, value)


def reverse_migrate(apps, schema_editor):
    plugin_data = dict(plugin)
    python_path = plugin_data.pop("model")
    Model = apps.get_model(*python_path.split("."))
    Model.objects.get(name=plugin_data["name"]).delete()


class Migration(migrations.Migration):
    atomic = False
    dependencies = [
        ("api_app", "0073_alter_updatecheckstatus_last_checked_at_and_more"),
        ("analyzers_manager", "0211_analyzer_config_internetdata"),
    ]

    operations = [migrations.RunPython(migrate, reverse_migrate)]
