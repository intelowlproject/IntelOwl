# Generated for IntelOwl SPUR analyzer integration

from django.db import migrations


def add_spur_us_analyzer(apps, schema_editor):
    AnalyzerConfig = apps.get_model("analyzers_manager", "AnalyzerConfig")
    Observable = apps.get_model("analyzers_manager", "Observable")
    AnalyzerParameter = apps.get_model("analyzers_manager", "AnalyzerParameter")
    PythonModule = apps.get_model("analyzers_manager", "PythonModule")

    module, _ = PythonModule.objects.get_or_create(
        module="spur_us.SpurUs",
        base_path="api_app.analyzers_manager.observable_analyzers",
    )

    analyzer, _ = AnalyzerConfig.objects.get_or_create(
        name="SpurUs",
        defaults={
            "description": "IP context, VPN, proxy, and anonymization lookup via SPUR.",
            "python_module": module,
            "type": "observable",
            "enabled": False,
        },
    )

    ip_obs, _ = Observable.objects.get_or_create(name="ip")
    analyzer.observables.add(ip_obs)

    AnalyzerParameter.objects.get_or_create(
        analyzer_config=analyzer,
        name="api_key",
        defaults={
            "type": "str",
            "description": "Optional SPUR API token sent in the Token header.",
            "is_secret": True,
            "required": False,
        },
    )


class Migration(migrations.Migration):
    dependencies = [
        ("analyzers_manager", "0210_remove_virushee_analyzers"),
    ]

    operations = [
        migrations.RunPython(add_spur_us_analyzer, migrations.RunPython.noop),
    ]
