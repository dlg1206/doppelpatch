"""
File: repo.py

Description: Worker for checking out versions of a repo

@author Derek Garcia
"""
import subprocess
from subprocess import SubprocessError, DEVNULL
from tempfile import TemporaryDirectory

import loggy


class RepoWorker:

    def __init__(self, repo_url: str, cwd: str | TemporaryDirectory):
        # check for git
        try:
            _exec(['git', '-v'])
        except SubprocessError as e:
            loggy.fatal("git is not installed", exception=e)

        # check for npm
        try:
            _exec(['npm', '-v'])
        except SubprocessError as e:
            loggy.fatal("npm is not installed", exception=e)

        # clone and setup repository
        self._cwd = cwd if isinstance(cwd, str) else cwd.name
        try:
            _exec(['git', 'clone', '--filter=blob:none', repo_url, self._cwd])
            _exec(['git', 'sparse-checkout', 'set', '--no-cone', '/package.json', '/package-lock.json'], cwd=self._cwd)
        except SubprocessError as e:
            loggy.fatal(f"Failed to checkout repo", exception=e, repo_url=repo_url)


def _exec(args: list[str], quiet: bool = True, **kwargs) -> None:
    """
    Wrapper for shell commands with command params

    :param args: Shell args
    :param quiet: Suppress output (Default: True)
    :param kwargs: Additional process args
    :raises SubprocessError: If shell command fails
    """
    quiet_args = {'stdout': DEVNULL, 'stderr': DEVNULL} if quiet else {}
    subprocess.run(args, check=True, **quiet_args, **kwargs)
