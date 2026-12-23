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
        "module": "darkeye.DarkEye",
        "base_path": "api_app.analyzers_manager.observable_analyzers",
    },
    "name": "DarkEye",
    "description": "Check a domain for ransomware, breach and stealer exposure in [DarkEye](https://darkeye.io/): listing metadata from [HaveIBeenRansom](https://haveibeenransom.com/howapi) and [Breach House](https://breach.house/docs) in one report, with the product and category of each record. Each product has its own optional API key and at least one is required; if one product fails, the other's results are kept. Records are investigation leads, not a verdict on the domain. Credentials, raw stealer records and proof files are never retrieved.",
    "disabled": False,
    "soft_time_limit": 120,
    "routing_key": "default",
    "health_check_status": True,
    "type": "observable",
    "docker_based": False,
    "maximum_tlp": "AMBER",
    "observable_supported": ["domain"],
    "supported_filetypes": [],
    "run_hash": False,
    "run_hash_type": "",
    "not_supported_filetypes": [],
    "mapping_data_model": {},
    "model": "analyzers_manager.AnalyzerConfig",
}

params = [
    {
        "python_module": {
            "module": "darkeye.DarkEye",
            "base_path": "api_app.analyzers_manager.observable_analyzers",
        },
        "name": "haveibeenransom_api_key",
        "type": "str",
        "description": "HaveIBeenRansom API key. Optional, but at least one of the two keys is required.",
        "is_secret": True,
        "required": False,
    },
    {
        "python_module": {
            "module": "darkeye.DarkEye",
            "base_path": "api_app.analyzers_manager.observable_analyzers",
        },
        "name": "breachhouse_api_key",
        "type": "str",
        "description": "Breach House API key. Optional, but at least one of the two keys is required.",
        "is_secret": True,
        "required": False,
    },
    {
        "python_module": {
            "module": "darkeye.DarkEye",
            "base_path": "api_app.analyzers_manager.observable_analyzers",
        },
        "name": "max_pages",
        "type": "int",
        "description": "Maximum number of HaveIBeenRansom result pages to request per domain.",
        "is_secret": False,
        "required": False,
    },
    {
        "python_module": {
            "module": "darkeye.DarkEye",
            "base_path": "api_app.analyzers_manager.observable_analyzers",
        },
        "name": "max_records",
        "type": "int",
        "description": "Maximum number of records kept per product.",
        "is_secret": False,
        "required": False,
    },
    {
        "python_module": {
            "module": "darkeye.DarkEye",
            "base_path": "api_app.analyzers_manager.observable_analyzers",
        },
        "name": "limit",
        "type": "int",
        "description": "Maximum number of Breach House results per section (ransomware, breaches, leads, stealers), up to 200.",
        "is_secret": False,
        "required": False,
    },
]

values = [
    {
        "parameter": {
            "python_module": {
                "module": "darkeye.DarkEye",
                "base_path": "api_app.analyzers_manager.observable_analyzers",
            },
            "name": "max_pages",
            "type": "int",
            "description": "Maximum number of HaveIBeenRansom result pages to request per domain.",
            "is_secret": False,
            "required": False,
        },
        "analyzer_config": "DarkEye",
        "connector_config": None,
        "visualizer_config": None,
        "ingestor_config": None,
        "pivot_config": None,
        "for_organization": False,
        "value": 5,
        "updated_at": "2026-12-23T17:02:09.743715Z",
        "owner": None,
    },
    {
        "parameter": {
            "python_module": {
                "module": "darkeye.DarkEye",
                "base_path": "api_app.analyzers_manager.observable_analyzers",
            },
            "name": "max_records",
            "type": "int",
            "description": "Maximum number of records kept per product.",
            "is_secret": False,
            "required": False,
        },
        "analyzer_config": "DarkEye",
        "connector_config": None,
        "visualizer_config": None,
        "ingestor_config": None,
        "pivot_config": None,
        "for_organization": False,
        "value": 100,
        "updated_at": "2026-12-23T17:02:09.751657Z",
        "owner": None,
    },
    {
        "parameter": {
            "python_module": {
                "module": "darkeye.DarkEye",
                "base_path": "api_app.analyzers_manager.observable_analyzers",
            },
            "name": "limit",
            "type": "int",
            "description": "Maximum number of Breach House results per section (ransomware, breaches, leads, stealers), up to 200.",
            "is_secret": False,
            "required": False,
        },
        "analyzer_config": "DarkEye",
        "connector_config": None,
        "visualizer_config": None,
        "ingestor_config": None,
        "pivot_config": None,
        "for_organization": False,
        "value": 25,
        "updated_at": "2026-12-23T17:02:09.759799Z",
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
