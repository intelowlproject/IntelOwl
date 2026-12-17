from django.db import migrations

BASE_PATH = "api_app.analyzers_manager.observable_analyzers"
MODULE = "censys.Censys"

PARAMS = [
    {
        "name": "api_token",
        "type": "str",
        "description": (
            "Censys Platform Personal Access Token, used as a Bearer token by the v3 "
            "API. Create one at https://app.censys.io/account/personal-access-tokens"
        ),
        "is_secret": True,
        "required": True,
    },
    {
        "name": "organization_id",
        "type": "str",
        "description": (
            "Censys organization ID. When set, requests are sent with "
            "X-Organization-ID and billed to that organization instead of the Free "
            "account wallet."
        ),
        "is_secret": False,
        "required": False,
    },
]

# credentials of the retired v2 Search API
LEGACY_PARAMS = ("api_id_name", "api_secret_name")


def _module(apps):
    PythonModule = apps.get_model("api_app", "PythonModule")
    return PythonModule.objects.filter(module=MODULE, base_path=BASE_PATH).first()


def add_v3_params(apps, schema_editor):
    Parameter = apps.get_model("api_app", "Parameter")
    module = _module(apps)
    if module is None:
        return
    for param in PARAMS:
        Parameter.objects.get_or_create(
            name=param["name"],
            python_module=module,
            defaults={
                "type": param["type"],
                "description": param["description"],
                "is_secret": param["is_secret"],
                "required": param["required"],
            },
        )
    # v2 is retired, so a fresh install has no legitimate api_id/api_secret to
    # enter. Leaving both required marks a correctly configured PAT install as
    # not runnable, therefore the legacy pair becomes optional.
    Parameter.objects.filter(name__in=LEGACY_PARAMS, python_module=module).update(required=False)


def remove_v3_params(apps, schema_editor):
    Parameter = apps.get_model("api_app", "Parameter")
    module = _module(apps)
    if module is None:
        return
    Parameter.objects.filter(name__in=[param["name"] for param in PARAMS], python_module=module).delete()
    Parameter.objects.filter(name__in=LEGACY_PARAMS, python_module=module).update(required=True)


class Migration(migrations.Migration):
    dependencies = [
        ("analyzers_manager", "0210_remove_virushee_analyzers"),
    ]

    operations = [migrations.RunPython(add_v3_params, remove_v3_params)]
    atomic = False
