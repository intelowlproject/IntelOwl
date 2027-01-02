# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

import json
import logging
import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from shlex import quote

import requests
from django.conf import settings

from api_app.analyzers_manager.classes import FileAnalyzer
from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.models import PythonModule
from api_app.mixins import RulesUtiliyMixin

logger = logging.getLogger(__name__)

BASE_LOCATION = f"{settings.MEDIA_ROOT}/capa"
RULES_LOCATION = f"{BASE_LOCATION}/capa-rules"
SIGNATURE_LOCATION = f"{BASE_LOCATION}/sigs"
RULES_FILE = f"{RULES_LOCATION}/capa_rules.zip"
RULES_URL = "https://github.com/mandiant/capa-rules/archive/refs/tags/"
CACHE_LOCATION = os.environ.get("XDG_CACHE_HOME", f"{settings.MEDIA_ROOT}/.cache")


class CapaInfo(FileAnalyzer, RulesUtiliyMixin):
    shellcode: bool
    arch: str
    timeout: float = 120
    force_pull_signatures: bool = False

    @classmethod
    def _ensure_cache_directory(cls) -> str:
        """
        Ensure a writable cache directory exists for capa.
        Returns the path to the writable cache directory.
        Falls back to a temporary directory if the primary location
        is not usable.
        """
        cache_dir = CACHE_LOCATION

        # Step 1: Create if it doesn't exist
        if not os.path.isdir(cache_dir):
            logger.info(f"Creating cache directory at {cache_dir}")
            try:
                os.makedirs(cache_dir, mode=0o755, exist_ok=True)
            except OSError as e:
                logger.warning(
                    f"Failed to create cache directory at {cache_dir}: {e}. Falling back to temporary directory."
                )
                return tempfile.mkdtemp(prefix="capa_cache_")

        # Step 2: Verify writability
        if not os.access(cache_dir, os.W_OK):
            logger.warning(
                f"Cache directory {cache_dir} exists but is not writable. Attempting to fix permissions."
            )
            try:
                os.chmod(cache_dir, 0o700)  # noqa: S103
            except OSError:
                logger.warning(f"Cannot fix permissions on {cache_dir}. Falling back to temporary directory.")
                return tempfile.mkdtemp(prefix="capa_cache_")

            # Re-check after chmod attempt
            if not os.access(cache_dir, os.W_OK):
                logger.warning(
                    f"Cache directory {cache_dir} still not writable after chmod. Falling back to temporary directory."
                )
                return tempfile.mkdtemp(prefix="capa_cache_")

        logger.debug(f"Cache directory verified as writable: {cache_dir}")
        return cache_dir

    @classmethod
    def _download_signatures(cls) -> None:
        logger.info(f"Downloading signatures at {SIGNATURE_LOCATION} now")

        parent = os.path.dirname(SIGNATURE_LOCATION)
        os.makedirs(parent, exist_ok=True)
        # download next to the old folder, so a failure leaves the old one untouched
        tmp_location = os.path.join(parent, f"sigs_tmp_{uuid.uuid4().hex}")
        os.mkdir(tmp_location)

        signatures_url = "https://api.github.com/repos/mandiant/capa/contents/sigs"
        try:
            response = requests.get(signatures_url, timeout=30)
            response.raise_for_status()

            for signature in response.json():
                signature_file_path = os.path.join(tmp_location, signature["name"])

                sig_content = requests.get(signature["download_url"], stream=True, timeout=30)
                sig_content.raise_for_status()
                with open(signature_file_path, mode="wb") as file:
                    for chunk in sig_content.iter_content(chunk_size=10 * 1024):
                        file.write(chunk)

            if os.path.exists(SIGNATURE_LOCATION):
                shutil.rmtree(SIGNATURE_LOCATION)
            os.replace(tmp_location, SIGNATURE_LOCATION)

        except Exception as e:
            logger.error(f"Failed to download signature: {e}")
            raise AnalyzerRunException("Failed to update signatures")
        finally:
            shutil.rmtree(tmp_location, ignore_errors=True)
        logger.info("Successfully updated signatures")

    @classmethod
    def update(cls, analyzer_module: PythonModule) -> bool:
        try:
            logger.info("Updating capa rules")
            response = requests.get("https://api.github.com/repos/mandiant/capa-rules/releases/latest")
            latest_version = response.json()["tag_name"]
            capa_rules_download_url = RULES_URL + latest_version + ".zip"

            cls._download_rules(
                rule_set_download_url=capa_rules_download_url,
                rule_set_directory=RULES_LOCATION,
                rule_file_path=RULES_FILE,
                latest_version=latest_version,
                analyzer_module=analyzer_module,
            )

            cls._unzip(Path(RULES_FILE))

            logger.info("Successfully updated capa rules")

            return True

        except Exception as e:
            logger.error(f"Failed to update capa rules with error: {e}")

        return False

    def run(self):
        cache_dir = self._ensure_cache_directory()
        try:
            response = requests.get("https://api.github.com/repos/mandiant/capa-rules/releases/latest")
            latest_version = response.json()["tag_name"]

            capa_analyzer_module = self.python_module

            update_status = (
                True
                if self._check_if_latest_version(latest_version, capa_analyzer_module)
                else self.update(capa_analyzer_module)
            )

            if self.force_pull_signatures or not os.path.isdir(SIGNATURE_LOCATION):
                self._download_signatures()

            if not (os.path.isdir(RULES_LOCATION)) and not update_status:
                raise AnalyzerRunException("Couldn't update capa rules")

            command: list[str] = ["/usr/local/bin/capa", "--quiet", "--json"]
            shell_code_arch = "sc64" if self.arch == "64" else "sc32"
            if self.shellcode:
                command.append("-f")
                command.append(shell_code_arch)

            # Setting default capa-rules path
            command.append("-r")
            command.append(RULES_LOCATION)

            # Setting default signatures location
            command.append("-s")
            command.append(SIGNATURE_LOCATION)

            command.append(quote(self.filepath))

            logger.info(
                f"Starting CAPA analysis for {self.filename} with hash: {self.md5} and command: {command}"
            )

            # Build subprocess environment with explicit cache directory
            process_env = os.environ.copy()
            process_env["XDG_CACHE_HOME"] = cache_dir

            process: subprocess.CompletedProcess = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=True,
                env=process_env,
            )

            result = json.loads(process.stdout)
            result["command_executed"] = command
            result["rules_version"] = latest_version

            logger.info(
                f"CAPA analysis successfully completed for file: {self.filename} with hash {self.md5}"
            )

        except subprocess.CalledProcessError as e:
            stderr = e.stderr
            logger.info(f"Capa Info failed to run for {self.filename} with hash: {self.md5} with command {e}")
            raise AnalyzerRunException(
                f" Analyzer for {self.filename} with hash: {self.md5} failed with error: {stderr}"
            )
        except subprocess.TimeoutExpired as e:
            logger.info(
                f"Capa Info timed out for {self.filename} with hash: {self.md5} "
                f"(cmd={getattr(e, 'cmd', None)}, timeout={getattr(e, 'timeout', None)})",
                exc_info=True,
            )
            raise AnalyzerRunException(f"Capa Info timed out after {self.timeout} seconds") from e
        finally:
            # Clean up temporary cache directory if a fallback was used
            if cache_dir != CACHE_LOCATION and os.path.isdir(cache_dir):
                shutil.rmtree(cache_dir, ignore_errors=True)

        return result
