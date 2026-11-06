"""
File: grype.py
Description: Interface for interacting with the Grype binary

Adapted from https://github.com/dlg1206/graven/blob/main/graven/anchore/grype.py

@author Derek Garcia
"""

import hashlib
import json
import os
import platform
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import loggy
import requests
import yaml
from loggy import Timer

GRYPE_BIN = "grype.exe" if platform.system() == "Windows" else "grype"
DB_SOURCE_FILE = "db_source"

GRYPE_TIMEOUT = 120  # 2 minute timeout


class GrypeScanFailure(RuntimeError):
    """Failed to scan with grype"""

    def __init__(self, sbom_file: str, return_code: int, stderr: str | None):
        """
        Create new scan failure

        :param sbom_file: Path to SBOM file
        :param return_code: return code of grype operation
        :param stderr: optional grype stderr output
        """
        super().__init__(f"syft scan failed for {sbom_file}")
        self.sbom_file = sbom_file
        self.return_code = return_code
        self.stderr = stderr


class GrypeDatabaseInstallFailure(RuntimeError):
    """Failed to install grype database"""

    def __init__(self, grype_db_url: str, return_code: int, stderr: str):
        """
        Create new installation failure

        :param grype_db_url: URL of database attempted to install
        """
        super().__init__(f"{return_code} | Failed to install '{grype_db_url}' | {stderr}")
        self.grype_db_url = grype_db_url
        self.return_code = return_code
        self.stderr = stderr


class Grype:
    """Grype scanner"""

    def __init__(self, bin_path: str = GRYPE_BIN, check_for_updates: bool = True, db_source_url: str | None = None):
        """
        Create new grype interface

        :param bin_path: Path to grype bin (Default: assume on path or in pwd)
        :param check_for_updates: Check grype db for updates (Default: true)
        :param db_source_url: Source url of specific grype database to use. If defined, database will not be updated
        """
        self._bin_path = bin_path
        self._db_source_url = db_source_url

        # ensure auto updates are off
        os.environ["GRYPE_DB_AUTO_UPDATE"] = "false"
        os.environ["GRYPE_CHECK_FOR_APP_UPDATE"] = "false"

        # verify installation
        try:
            version = self.get_version()
        except subprocess.CalledProcessError as e:
            raise FileNotFoundError("Could not find grype binary; is it on the path or in pwd?") from e
        loggy.debug_info(f"Using grype {version}")

        # install requested db if not match
        if db_source_url:
            if not self._cache_match_url():
                self._install_grype_db()
        # else download updates if requested
        elif check_for_updates:
            self._update_grype_db()

    def _get_grype_cache_dir(self) -> str:
        """
        :return: Path to Grype db cache dir
        """
        result = subprocess.run(
            f"{self._bin_path} config",
            shell=True,
            capture_output=True,  # Capture stdout & stderr
            text=True,  # Return output as string
            check=True  # Raise error if command fails
        )
        cache_dir = yaml.safe_load(result.stdout.strip())['db']['cache-dir']
        return str(Path(cache_dir).expanduser())

    def _cache_match_url(self) -> bool:
        """
        Check if cached hash of the url downloaded database matches the one requested

        :return: True if match, false otherwise
        :raises ValueError: If the database source was not set
        """
        # err if not set
        if self._db_source_url is None:
            raise ValueError("Database source url has not been set")

        loggy.info("Checking cached database")
        cache_dir = self._get_grype_cache_dir()
        cache_source_file = f"{cache_dir}{os.sep}{DB_SOURCE_FILE}"
        if os.path.exists(cache_source_file):
            with open(cache_source_file, 'r', encoding='utf-8') as f:
                cache_source_hash = f.read().strip()
            # check if already downloaded
            if cache_source_hash == hashlib.sha256(self._db_source_url.encode()).hexdigest():
                loggy.info(f"'{self._db_source_url}' already downloaded")
                return True
            loggy.warn("Cached source does not match requested url")
        else:
            loggy.warn("No cached source to check")
        return False

    def _install_grype_db(self) -> None:
        """
        Download database to use from url

        :raises ValueError: If the database source was not set
        """

        # err if not set
        if self._db_source_url is None:
            raise ValueError("Database source url has not been set")

        loggy.info(f"Downloading the grype database, this may take a few minutes", url=self._db_source_url)
        with TemporaryDirectory() as tmp_dir:
            grype_db_file = self._db_source_url.split('/')[-1].replace(':', '_')
            grype_db_tarball = f"{tmp_dir}{os.sep}{grype_db_file}"
            # download tarball
            timer = Timer()
            with requests.get(self._db_source_url, timeout=999) as response:
                response.raise_for_status()
                with open(grype_db_tarball, "wb") as file:
                    file.write(response.content)
            # install db
            timer = Timer()
            loggy.info(f"Downloaded grype database in {timer.format_time()}s. Installing database. . .")
            result = subprocess.run([self._bin_path, "db", "import", grype_db_tarball],
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.PIPE,
                                    encoding='utf-8',
                                    check=False)
            if result.returncode:
                raise GrypeDatabaseInstallFailure(self._db_source_url, result.returncode, result.stderr)
        loggy.info(f"Installed database in {timer.format_time()}s")

        # cache download
        cache_source_file = f"{self._get_grype_cache_dir()}{os.sep}{DB_SOURCE_FILE}"
        with open(cache_source_file, 'w', encoding='utf-8') as f:
            f.write(hashlib.sha256(self._db_source_url.encode('utf-8')).hexdigest())

    def _update_grype_db(self) -> None:
        """
        Update local grype db if needed

        :raises GrypeDatabaseInstallFailure: If failed to install vulnerability database
        """
        loggy.info("Checking grype database status")
        db_status = subprocess.run([self._bin_path, "db", "check"],
                                   stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL,
                                   check=False).returncode
        # db is update to date
        if not db_status:
            loggy.info("grype database is up to date")
            return

        # update db
        timer = Timer()
        loggy.warn("grype database needs to be updated!")
        loggy.warn("THIS MAY TAKE A FEW MINUTES, ESPECIALLY IF THIS IS THE FIRST RUN")
        loggy.warn("Subsequent runs will be faster (only if using cached volume if using docker)")
        result = subprocess.run([self._bin_path, "db", "update"],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE,
                                encoding='utf-8',
                                check=False)
        if result.returncode:
            raise GrypeDatabaseInstallFailure("latest", result.returncode, result.stderr)
        loggy.info(f"Updated grype vulnerability database in {timer.format_time()}s")

        # remove the cached source if it exists
        cache_source_file = f"{self._get_grype_cache_dir()}{os.sep}{DB_SOURCE_FILE}"
        if os.path.exists(cache_source_file):
            os.remove(cache_source_file)
            loggy.debug_info("Removed cached source url")

    def scan(self, sbom_file: str) -> dict[str, Any]:
        """
        Scan SBOM file for CVEs

        :param sbom_file: Path to syft SBOM to scan
        :return: Grype JSON
        :raises GrypeScanFailure: If grype fails to scan
        :raises TimeoutExpired: If the grype scan exceeds max timeout
        """
        timer = Timer()
        try:
            result = subprocess.run([self._bin_path, f"sbom:{sbom_file}", '--by-cve', '-o', 'json'],
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE,
                                    check=False,
                                    timeout=GRYPE_TIMEOUT)
            # non-zero error
            if result.returncode:
                raise GrypeScanFailure(sbom_file, result.returncode, result.stderr.decode())
            # load into dict
            loggy.info(f"Scanned in {timer.format_time()}s")
            return json.loads(result.stdout.strip())
        except GrypeScanFailure as e:
            loggy.debug_error(f"Failed in {timer.format_time()}s", exception=e)
            raise

    def get_version(self) -> str:
        """
        Check the version of grype

        :return: grype version
        """
        result = subprocess.run(f"{self._bin_path} --version",
                                shell=True,
                                capture_output=True,  # Capture stdout & stderr
                                text=True,  # Return output as string
                                check=True  # Raise error if command fails
                                )
        return result.stdout.strip().removeprefix("grype ")

    @property
    def db_source(self) -> str | None:
        """
        :return: Grype database source
        """
        return self._db_source_url
