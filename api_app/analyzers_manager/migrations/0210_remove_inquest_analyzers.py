# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from django.db import migrations

REMOVED_CONFIGS = ["InQuest_DFI", "InQuest_IOCdb", "InQuest_REPdb"]
INQUEST_MODULE = "inquest.InQuest"
INQUEST_BASE_PATH = "api_app.analyzers_manager.observable_analyzers"


def remove_inquest_analyzers(apps, schema_editor):
    """Remove retired InQuest analyzer records and their scheduled tasks."""
    PythonModule = apps.get_model("api_app", "PythonModule")
    AnalyzerConfig = apps.get_model("analyzers_manager", "AnalyzerConfig")
    OrganizationPluginConfiguration = apps.get_model("api_app", "OrganizationPluginConfiguration")
    ContentType = apps.get_model("contenttypes", "ContentType")
    PeriodicTask = apps.get_model("django_celery_beat", "PeriodicTask")

    python_module = PythonModule.objects.filter(
        module=INQUEST_MODULE,
        base_path=INQUEST_BASE_PATH,
    ).first()

    config_ids = set(AnalyzerConfig.objects.filter(name__in=REMOVED_CONFIGS).values_list("pk", flat=True))
    if python_module:
        config_ids.update(
            AnalyzerConfig.objects.filter(python_module_id=python_module.pk).values_list("pk", flat=True)
        )

    task_ids = []
    if python_module and python_module.update_task_id:
        task_ids.append(python_module.update_task_id)

    configurations = AnalyzerConfig.objects.filter(pk__in=config_ids)
    task_ids.extend(configurations.values_list("health_check_task_id", flat=True))

    content_type = ContentType.objects.filter(
        app_label="analyzers_manager",
        model="analyzerconfig",
    ).first()
    if content_type and config_ids:
        organization_configurations = OrganizationPluginConfiguration.objects.filter(
            content_type=content_type,
            object_id__in=config_ids,
        )
        task_ids.extend(organization_configurations.values_list("rate_limit_enable_task_id", flat=True))
        organization_configurations.delete()

    PeriodicTask.objects.filter(pk__in=[task_id for task_id in task_ids if task_id]).delete()
    configurations.delete()
    if python_module:
        python_module.delete()


class Migration(migrations.Migration):
    dependencies = [
        ("api_app", "0073_alter_updatecheckstatus_last_checked_at_and_more"),
        ("analyzers_manager", "0209_remove_spyse_crxcavator_analyzers"),
        ("contenttypes", "0002_remove_content_type_name"),
        ("django_celery_beat", "0001_initial"),
        ("playbooks_manager", "0071_remove_inquest_from_reputation_playbooks"),
    ]

    operations = [
        migrations.RunPython(remove_inquest_analyzers, migrations.RunPython.noop),
    ]
