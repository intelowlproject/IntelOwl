# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

import os
import tempfile
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.file_analyzers import capa_info


class CapaSignatureDownloadTest(SimpleTestCase):
    def test_failed_download_keeps_old_signatures(self):
        with tempfile.TemporaryDirectory() as tmp:
            sigs = os.path.join(tmp, "sigs")
            os.makedirs(sigs)
            old = os.path.join(sigs, "old.sig")
            with open(old, "w") as f:
                f.write("old")

            # what GitHub sends back when rate limited
            reply = MagicMock()
            reply.json.return_value = {"message": "API rate limit exceeded"}

            with (
                patch.object(capa_info, "SIGNATURE_LOCATION", sigs),
                patch.object(capa_info.requests, "get", return_value=reply),
                self.assertRaises(AnalyzerRunException),
            ):
                capa_info.CapaInfo._download_signatures()

            self.assertTrue(os.path.exists(old), "old signatures were deleted")
