# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from importlib import import_module

from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.db.migrations.loader import MigrationLoader
from django_celery_beat.models import CrontabSchedule, PeriodicTask

from api_app.analyzers_manager.models import AnalyzerConfig
from api_app.choices import PythonModuleBasePaths
from api_app.models import OrganizationPluginConfiguration
from api_app.playbooks_manager.models import PlaybookConfig
from certego_saas.apps.organization.organization import Organization
from tests import CustomTestCase

analyzer_migration = import_module("api_app.analyzers_manager.migrations.0211_remove_inquest_analyzers")
playbook_migration = import_module(
    "api_app.playbooks_manager.migrations.0071_remove_inquest_from_reputation_playbooks"
)


class RemoveInQuestAnalyzersMigrationTestCase(CustomTestCase):
    def test_removed_analyzers_and_playbook_references(self):
        apps = MigrationLoader(connection).project_state().apps
        HistoricalPythonModule = apps.get_model("api_app", "PythonModule")
        HistoricalParameter = apps.get_model("api_app", "Parameter")
        HistoricalPluginConfig = apps.get_model("api_app", "PluginConfig")
        HistoricalAnalyzerConfig = apps.get_model("analyzers_manager", "AnalyzerConfig")

        schedule = CrontabSchedule.objects.create(minute="0", hour="0")
        update_task = PeriodicTask.objects.create(
            name="InQuestTestUpdate",
            task="intel_owl.tasks.update",
            crontab=schedule,
        )
        python_module = HistoricalPythonModule.objects.create(
            module="inquest.InQuest",
            base_path=PythonModuleBasePaths.ObservableAnalyzer.value,
            update_task_id=update_task.pk,
        )

        configs = []
        health_check_tasks = []
        rate_limit_tasks = []
        organization = Organization.create("inquest_migration_test_org", self.user)
        content_type = ContentType.objects.get_for_model(AnalyzerConfig)
        for config_name in ["InQuest_DFI", "InQuest_IOCdb", "InQuest_REPdb"]:
            health_check_task = PeriodicTask.objects.create(
                name=f"{config_name}TestHealthCheck",
                task="intel_owl.tasks.health_check",
                crontab=schedule,
            )
            rate_limit_task = PeriodicTask.objects.create(
                name=f"{config_name}TestRateLimit",
                task="intel_owl.tasks.enable_configuration_for_org_for_rate_limit",
                crontab=schedule,
            )
            config = AnalyzerConfig.objects.create(
                name=config_name,
                python_module_id=python_module.pk,
                description="test",
                type="observable",
                observable_supported=["ip", "domain"],
                health_check_task=health_check_task,
            )
            OrganizationPluginConfiguration.objects.create(
                content_type=content_type,
                object_id=config.pk,
                organization=organization,
                rate_limit_enable_task=rate_limit_task,
            )
            configs.append(config)
            health_check_tasks.append(health_check_task)
            rate_limit_tasks.append(rate_limit_task)

        parameter = HistoricalParameter.objects.create(
            python_module_id=python_module.pk,
            name="api_key_name",
            type="str",
            description="test",
            is_secret=True,
            required=False,
        )
        plugin_config = HistoricalPluginConfig.objects.create(
            parameter_id=parameter.pk,
            value="test",
            owner_id=self.user.pk,
            for_organization=False,
            analyzer_config_id=configs[0].pk,
        )

        playbooks = PlaybookConfig.objects.filter(
            name__in=[
                "Popular_IP_Reputation_Services",
                "Popular_URL_Reputation_Services",
            ]
        )
        repdb_config = AnalyzerConfig.objects.get(name="InQuest_REPdb")
        for playbook in playbooks:
            playbook.analyzers.add(repdb_config)

        playbook_migration.remove_inquest_from_reputation_playbooks(apps, None)
        self.assertEqual(playbooks.count(), 2)
        for playbook in playbooks:
            self.assertFalse(playbook.analyzers.filter(pk=repdb_config.pk).exists())

        analyzer_migration.remove_inquest_analyzers(apps, None)

        self.assertFalse(
            HistoricalAnalyzerConfig.objects.filter(name__in=analyzer_migration.REMOVED_CONFIGS).exists()
        )
        self.assertFalse(
            HistoricalPythonModule.objects.filter(
                module=analyzer_migration.INQUEST_MODULE,
                base_path=analyzer_migration.INQUEST_BASE_PATH,
            ).exists()
        )
        self.assertFalse(
            OrganizationPluginConfiguration.objects.filter(
                content_type=content_type,
                object_id__in=[config.pk for config in configs],
            ).exists()
        )
        self.assertFalse(
            PeriodicTask.objects.filter(
                pk__in=[
                    update_task.pk,
                    *(task.pk for task in health_check_tasks),
                    *(task.pk for task in rate_limit_tasks),
                ]
            ).exists()
        )
        self.assertFalse(HistoricalParameter.objects.filter(pk=parameter.pk).exists())
        self.assertFalse(HistoricalPluginConfig.objects.filter(pk=plugin_config.pk).exists())

        analyzer_migration.remove_inquest_analyzers(apps, None)
        playbook_migration.remove_inquest_from_reputation_playbooks(apps, None)
