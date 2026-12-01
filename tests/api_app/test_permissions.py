# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

from types import SimpleNamespace
from unittest.mock import MagicMock

from django.test import SimpleTestCase

from api_app.permissions import (
    IsObjectOwnerOrSameOrgPermission,
    IsObjectSameOrgPermission,
)


class IsObjectSameOrgPermissionTestCase(SimpleTestCase):
    def setUp(self):
        self.request = MagicMock()

    def test_owner_none(self):
        obj = SimpleNamespace(owner=None)
        self.assertFalse(IsObjectSameOrgPermission().has_object_permission(self.request, None, obj))
        self.assertFalse(IsObjectOwnerOrSameOrgPermission().has_object_permission(self.request, None, obj))

    def test_owner_missing(self):
        obj = object()
        self.assertFalse(IsObjectSameOrgPermission().has_object_permission(self.request, None, obj))
        self.assertFalse(IsObjectOwnerOrSameOrgPermission().has_object_permission(self.request, None, obj))
