# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

"""Tests for the object-level permission classes in ``api_app.permissions``."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from django.test import SimpleTestCase

from api_app.permissions import (
    IsObjectOwnerOrSameOrgPermission,
    IsObjectSameOrgPermission,
)


class IsObjectSameOrgPermissionTestCase(SimpleTestCase):
    """Check that same-org permissions deny access to objects without an owner."""

    def setUp(self):
        """Build a mock request and instantiate the permissions under test.

        ``IsObjectOwnerOrSameOrgPermission`` is a DRF ``OperandHolder``
        (``IsObjectSameOrgPermission | IsObjectOwnerPermission``): calling it
        returns the composed ``OR`` permission that exposes
        ``has_object_permission``.
        """
        self.request = MagicMock()
        self.same_org = IsObjectSameOrgPermission()
        self.owner_or_same_org = IsObjectOwnerOrSameOrgPermission()  # skipcq: PYL-E1102

    def test_owner_none(self):
        """An object whose ``owner`` is ``None`` must not be accessible."""
        obj = SimpleNamespace(owner=None)
        self.assertFalse(self.same_org.has_object_permission(self.request, None, obj))
        self.assertFalse(self.owner_or_same_org.has_object_permission(self.request, None, obj))

    def test_owner_missing(self):
        """An object with no ``owner`` attribute at all must not be accessible."""
        obj = object()
        self.assertFalse(self.same_org.has_object_permission(self.request, None, obj))
        self.assertFalse(self.owner_or_same_org.has_object_permission(self.request, None, obj))
