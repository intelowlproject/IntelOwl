# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from importlib import import_module

from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.db.migrations.loader import MigrationLoader
from django_celery_beat.models import PeriodicTask
from kombu import uuid

from api_app.analyzables_manager.models import Analyzable
from api_app.analyzers_manager.models import AnalyzerConfig, AnalyzerReport
from api_app.choices import Classification
from api_app.models import Job, OrganizationPluginConfiguration, Parameter, PluginConfig, PythonModule
from certego_saas.apps.organization.organization import Organization
from tests import CustomTestCase

migration = import_module("api_app.analyzers_manager.migrations.0210_remove_virushee_analyzers")

# name, module, base path and type of the analyzer configs the migration removes
REMOVED_ANALYZERS = [
    ("Virushee_CheckHash", *migration.REMOVED_MODULES[0], "observable"),
    ("Virushee_Scan", *migration.REMOVED_MODULES[1], "file"),
]


class RemoveVirusheeMigrationTestCase(CustomTestCase):
    def _create_analyzer(self, apps, name, module, base_path, analyzer_type):
        # Recreate the analyzer with all three periodic tasks and a secret, as an
        # instance that had it configured would have them.
        crontab = apps.get_model("django_celery_beat", "CrontabSchedule").objects.create(minute="0", hour="0")
        historical_task = apps.get_model("django_celery_beat", "PeriodicTask")
        tasks = {
            "update": historical_task.objects.create(
                name=f"{name}TestUpdate", task="intel_owl.tasks.update", crontab=crontab
            ),
            "health_check": historical_task.objects.create(
                name=f"{name}TestHealthCheck", task="intel_owl.tasks.health_check", crontab=crontab
            ),
            "rate_limit": historical_task.objects.create(
                name=f"{name}TestRateLimitCleaner",
                task="enable_configuration_for_org_for_rate_limit",
                crontab=crontab,
            ),
        }
        pm = apps.get_model("api_app", "PythonModule").objects.create(
            module=module, base_path=base_path, update_task=tasks["update"]
        )
        config = apps.get_model("analyzers_manager", "AnalyzerConfig").objects.create(
            name=name,
            python_module=pm,
            description="test",
            disabled=False,
            type=analyzer_type,
            observable_supported=["hash"] if analyzer_type == "observable" else [],
            run_hash=False,
            health_check_task=tasks["health_check"],
        )
        parameter = apps.get_model("api_app", "Parameter").objects.create(
            name="api_key_name",
            type="str",
            description="test",
            is_secret=True,
            required=True,
            python_module=pm,
        )
        value = apps.get_model("api_app", "PluginConfig").objects.create(
            parameter=parameter,
            value="secret",
            owner_id=self.user.pk,
            for_organization=False,
            analyzer_config=config,
        )
        return pm, config, parameter, value, tasks

    def test_analyzers_absent_after_migrations(self):
        for name, module, base_path, _ in REMOVED_ANALYZERS:
            with self.subTest(name=name):
                self.assertFalse(AnalyzerConfig.objects.filter(name=name).exists())
                self.assertFalse(PythonModule.objects.filter(module=module, base_path=base_path).exists())

    def test_analyzers_removed_and_existing_jobs_survive(self):
        apps = MigrationLoader(connection).project_state().apps
        org = Organization.create("test_org", self.user)
        kept_config = AnalyzerConfig.objects.get(name="Classic_DNS")
        created = []
        for name, module, base_path, analyzer_type in REMOVED_ANALYZERS:
            pm, config, parameter, value, tasks = self._create_analyzer(
                apps, name, module, base_path, analyzer_type
            )
            org_configuration = OrganizationPluginConfiguration.objects.create(
                content_type=ContentType.objects.get_for_model(AnalyzerConfig),
                object_id=config.pk,
                organization=org,
                disabled=True,
                rate_limit_enable_task_id=tasks["rate_limit"].pk,
            )
            removed_config = AnalyzerConfig.objects.get(pk=config.pk)
            analyzable = Analyzable.objects.create(name=f"{name}.com", classification=Classification.GENERIC)
            job = Job.objects.create(analyzable=analyzable, status=Job.STATUSES.REPORTED_WITHOUT_FAILS.value)
            job.analyzers_requested.set([removed_config, kept_config])
            job.analyzers_to_execute.set([removed_config, kept_config])
            for report_config in (removed_config, kept_config):
                AnalyzerReport.objects.create(
                    report={},
                    job=job,
                    config=report_config,
                    status=AnalyzerReport.STATUSES.SUCCESS.value,
                    task_id=str(uuid()),
                    parameters={},
                )
            created.append((name, pm, parameter, value, tasks, org_configuration, job))

        migration.migrate(apps, None)

        for name, pm, parameter, value, tasks, org_configuration, job in created:
            with self.subTest(name=name):
                self.assertFalse(AnalyzerConfig.objects.filter(name=name).exists())
                self.assertFalse(PythonModule.objects.filter(pk=pm.pk).exists())
                self.assertFalse(Parameter.objects.filter(pk=parameter.pk).exists())
                self.assertFalse(PluginConfig.objects.filter(pk=value.pk).exists())
                self.assertFalse(
                    OrganizationPluginConfiguration.objects.filter(pk=org_configuration.pk).exists()
                )
                self.assertFalse(
                    PeriodicTask.objects.filter(pk__in=[task.pk for task in tasks.values()]).exists()
                )
                self.assertTrue(Job.objects.filter(pk=job.pk).exists())
                self.assertEqual(
                    list(AnalyzerReport.objects.filter(job=job).values_list("config__name", flat=True)),
                    ["Classic_DNS"],
                )
                self.assertEqual(
                    list(job.analyzers_requested.values_list("name", flat=True)), ["Classic_DNS"]
                )
                self.assertEqual(
                    list(job.analyzers_to_execute.values_list("name", flat=True)), ["Classic_DNS"]
                )
        self.assertTrue(AnalyzerConfig.objects.filter(name="Classic_DNS").exists())
