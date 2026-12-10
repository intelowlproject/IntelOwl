# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from django.db import migrations


def remove_inquest_from_reputation_playbooks(apps, schema_editor):
    """Detach InQuest_REPdb from the prebuilt reputation playbooks."""
    PlaybookConfig = apps.get_model("playbooks_manager", "PlaybookConfig")
    AnalyzerConfig = apps.get_model("analyzers_manager", "AnalyzerConfig")

    inquest_config = AnalyzerConfig.objects.filter(name="InQuest_REPdb").first()
    if not inquest_config:
        return

    playbooks = PlaybookConfig.objects.filter(
        name__in=[
            "Popular_IP_Reputation_Services",
            "Popular_URL_Reputation_Services",
        ]
    )
    for playbook in playbooks:
        playbook.analyzers.remove(inquest_config)


class Migration(migrations.Migration):
    dependencies = [
        ("analyzers_manager", "0209_remove_spyse_crxcavator_analyzers"),
        ("playbooks_manager", "0070_add_vpndetection_to_free_to_use"),
    ]

    operations = [
        migrations.RunPython(remove_inquest_from_reputation_playbooks, migrations.RunPython.noop),
    ]
