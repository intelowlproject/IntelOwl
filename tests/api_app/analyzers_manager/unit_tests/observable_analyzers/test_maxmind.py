# tests/api_app/analyzers_manager/unit_tests/observable_analyzers/test_maxmind.py

import io
import tarfile
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import override_settings

from api_app.analyzers_manager.observable_analyzers.maxmind import (
    Maxmind,
    MaxmindDBManager,
)
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)


class MaxmindTestCase(BaseAnalyzerTest):
    analyzer_class = Maxmind

    @staticmethod
    def get_mocked_response():
        return patch.object(
            Maxmind,
            "run",
            return_value={
                "autonomous_system_number": 15169,
                "autonomous_system_organization": "Google LLC",
                "country": {"iso_code": "US", "names": {"en": "United States"}},
            },
        )

    def test_extract_db_to_media_root_blocks_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            media_root = Path(tmp) / "media"
            media_root.mkdir()
            tar_path = Path(tmp) / "evil.tar.gz"
            with tarfile.open(tar_path, mode="w:gz") as tf:
                payload = b"escaped"
                info = tarfile.TarInfo("../escaped.txt")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))

            with override_settings(MEDIA_ROOT=media_root):
                with self.assertRaises(tarfile.OutsideDestinationError):
                    MaxmindDBManager._extract_db_to_media_root(str(tar_path))
            self.assertFalse((Path(tmp) / "escaped.txt").exists())
