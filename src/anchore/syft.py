"""
File: syft.py
Description: Interface for interacting with the Syft binary

Adapted from https://github.com/dlg1206/graven/blob/main/graven/anchore/syft.py

@author Derek Garcia
"""
import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Any

import loggy
from loggy import Timer

SYFT_BIN = "syft.exe" if platform.system() == "Windows" else "syft"
SYFT_TIMEOUT = 60  # 1 minute timeout


class SyftScanFailure(RuntimeError):
    """Failed to scan with syft"""

    def __init__(self, directory: str, return_code: int, stderr: str | None):
        """
        Create new scan failure

        :param directory: Path of scan directory
        :param return_code: Return code of syft operation
        :param stderr: Optional syft stderr output
        """
        super().__init__(f"syft scan failed for {directory}")
        self.directory = directory
        self.return_code = return_code
        self.stderr = stderr


class Syft:
    """Syft scanner"""

    def __init__(self, bin_path: str = SYFT_BIN):
        """
        Create new syft interface

        :param bin_path: Path to syft bin (Default: assume on path or in pwd)
        """
        self._bin_path = bin_path
        # verify installation
        try:
            version = self.get_version()
        except subprocess.CalledProcessError as e:
            raise FileNotFoundError("Could not find syft binary; is it on the path or in pwd?") from e
        loggy.debug_info(f"Using syft {version}")
        # ensure auto updates are off
        os.environ["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
        # ensure just using js scanner
        os.environ["SYFT_DEFAULT_CATALOGERS"] = "javascript"
        os.environ["SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES"] = 'false'

    def scan(self, directory: str) -> dict[str, Any]:
        """
        Scan package-lock.json to generate an SBOM from

        :param directory: Path to directory to scan
        :return: Syft SBOM
        :raises FileNotFoundError: If directory does not contain package-lock.json file
        :raises SyftScanFailure: If syft fails to scan
        :raises TimeoutExpired: If the syft scan exceeds max timeout
        """
        # err if lock file dne
        if not Path(f"{directory}/package-lock.json").is_file():
            raise FileNotFoundError("package-lock.json file does not exists in the requested directory")
        loggy.info(f"Scanning {directory}/package-lock.json")
        timer = Timer()
        result = subprocess.run([self._bin_path, 'file:package-lock.json', '-o', 'syft-json'],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                check=False,
                                cwd=directory,
                                text=True,
                                timeout=SYFT_TIMEOUT)
        # non-zero, non-one error
        if result.returncode:
            raise SyftScanFailure(directory, result.returncode, result.stderr.strip())
        # load into dict
        loggy.info(f"Scanned {directory}/package-lock.json in {timer.format_time()}s")
        return json.loads(result.stdout.strip())

    def get_version(self) -> str:
        """
        Check the version of syft

        :return: syft version
        """
        result = subprocess.run(
            f"{self._bin_path} --version",
            shell=True,
            capture_output=True,  # Capture stdout & stderr
            text=True,  # Return output as string
            check=True  # Raise error if command fails
        )
        return result.stdout.strip().removeprefix("syft ")
