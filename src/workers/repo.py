"""
File: repo.py

Description: Worker for checking out versions of a repo

@author Derek Garcia
"""
import json
import shutil
import subprocess
from collections import deque
from datetime import datetime
from pathlib import Path
from subprocess import DEVNULL, CalledProcessError
from tempfile import TemporaryDirectory
from typing import Any

import loggy

from workers.models import NpmPackage


class RepoWorker:

    def __init__(self, repo_url: str, cwd: str | TemporaryDirectory, branch: str = "main"):

        self._cwd = cwd if isinstance(cwd, str) else cwd.name
        self._branch = branch
        self._node_modules = Path(f"{self._cwd}/node_modules")

        # check for git
        try:
            git_version = self._exec(['git', '-v'], use_cwd=False, quiet=False)
            loggy.debug_info(f"Using {git_version}")
        except CalledProcessError as e:
            loggy.fatal("git is not installed", exception=e)

        # check for npm
        try:
            npm_version = self._exec(['npm', '-v'], use_cwd=False, quiet=False)
            loggy.debug_info(f"Using npm version {npm_version}")
        except CalledProcessError as e:
            loggy.fatal("npm is not installed", exception=e)

        # clone and setup repository
        try:
            self._exec(['git', 'clone', '--filter=blob:none', repo_url, self._cwd], quiet=False)
            self._exec(['git', 'sparse-checkout', 'set', '--no-cone', '/package.json', '/package-lock.json'],
                       cwd=self._cwd)
        except CalledProcessError as e:
            loggy.fatal(f"Failed to checkout repo", exception=e, strderr=e.stderr, repo_url=repo_url)

    def _exec(self, args: list[str], check=True, quiet: bool = True, use_cwd: bool = True, **kwargs) -> None | str:
        """
        Wrapper for shell commands with command params

        :param args: Shell args
        :param check: Raise CalledProcessError if non-zero exit
        :param quiet: Suppress output (Default: True)
        :param use_cwd: Run command in cwd (Default: True)
        :param kwargs: Additional process args
        :returns: None if quiet is false, stdout otherwise
        :raises CalledProcessError: If shell command fails
        """
        params: dict[str, Any] = (
            {'stdout': DEVNULL, 'stderr': DEVNULL}
            if quiet else
            {'capture_output': True, 'text': True}
        )
        if use_cwd:
            params['cwd'] = self._cwd

        loggy.debug_info("Running shell command", cmd=f"{' '.join(args)}")
        out = subprocess.run(args, check=check, **{**params, **kwargs})
        return None if out.stdout is None else out.stdout.strip()

    def _checkout_at_date(self, cutoff: datetime) -> tuple[str, datetime]:
        """
        Checkout the repo as it was at the cutoff date

        :param cutoff: Datetime of the cutoff
        :return: The latest commit sha and timestamp as of the cutoff
        :raises RuntimeError: If repo has no commits before the cutoff or cannot get the timestamp of the commit
        """
        # get sha
        sha = self._exec(
            ["git", "rev-list", "-n", "1", "--abbrev-commit", f"--before={cutoff.isoformat()}", self._branch],
            quiet=False
        )
        # error if couldn't check out
        if not sha:
            raise RuntimeError(f"No commit on {self._branch} before {cutoff.isoformat()}")
        # checkout if found
        loggy.info("Checking out commit", commit=sha)
        self._exec(["git", "checkout", sha])
        ts = self._exec(['git', 'show', '-s', '--format=%ct', 'HEAD'], quiet=False)
        if not ts:
            raise RuntimeError(f"Failed to get commit timestamp of {sha}")
        return sha, datetime.fromtimestamp(int(ts))

    def _npm_ci(self, clear_modules: bool = True) -> None:
        """
        Install dependencies with npm ci
        :
        :param clear_modules: Remove the old node_modules folder iff exist (Default: True)
        """
        if clear_modules and self._node_modules.exists():
            shutil.rmtree(self._node_modules)
        self._exec(['npm', 'ci', '--ignore-scripts', '--omit=dev'])

    def _npm_update(self, cutoff: datetime) -> None:
        """
        Update the package-lock.json file to the latest packages as of a cutoff date

        :param cutoff: Datetime of the cutoff
        """
        # rm old lock file iff exist
        lock_file = Path(f"{self._cwd}/package-lock.json")
        if lock_file.exists():
            shutil.rmtree(lock_file)
        # update
        self._exec(['npm', 'install', f'--before={cutoff.strftime('%Y-%m-%dT%H:%M:%SZ')}', '--package-lock-only'])

    def _npm_ls(self) -> dict[str, Any]:
        """
        Load the npm dependency tree into a dict for parsing

        :return: JSON dependency tree
        :raises RuntimeError: If fail to generate tree
        """
        output = self._exec(['npm', 'ls', '--all', '--omit=dev', '--json'], quiet=False)
        if output is None:
            raise RuntimeError("Failed to load dependency tree")
        return json.loads(output)

    def start(self, start: datetime, end: datetime, interval: int = 30) -> None:
        pass


def _parse_dependency_tree(tree: dict[str, Any]) -> list[tuple[int, NpmPackage, NpmPackage]]:
    """
    Parse `npm ls --all --json` dependency tree to get all transitive dependencies

    :param tree: npm dependency tree
    :return:
    """
    root = NpmPackage(tree['name'], tree['version'])
    # 1. Collect edges (parent_id, child_id)
    edges = set()

    def walk(parent: NpmPackage, data: dict[str, Any]) -> None:
        """
        Internal recursive helper to walk the dependency tree and collect unique direct dependencies

        :param parent: Parent package
        :param data: Parent package data
        """
        for n, info in data.get("dependencies", {}).items():
            version = info.get("version")
            # unresolved optional/peer entry
            if version is None:
                continue
            # record relationship
            child = NpmPackage(n, version)
            edges.add((parent, child))
            # fetch all child dep info
            walk(child, info)

    # build dependencies
    walk(root, tree)

    # 2. Shortest distance from root to each package (BFS)
    children = {}
    for p, c in edges:
        children.setdefault(p, []).append(c)

    dist = {root: 0}
    queue = deque([root])
    while queue:
        node = queue.popleft()
        for c in children.get(node, []):
            if c not in dist:
                dist[c] = dist[node] + 1
                queue.append(c)

    # 3. Rows: (distance, parent_id, child_id)
    return sorted(
        ((dist[p] + 1, p, c) for p, c in edges), key=lambda r: r[0]
    )
