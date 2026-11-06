"""
File: repo.py

Description: Worker for checking out versions of a repo

@author Derek Garcia
"""
import base64
import json
import shutil
import subprocess
import uuid
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path
from queue import Queue
from subprocess import DEVNULL, CalledProcessError
from tempfile import TemporaryDirectory, NamedTemporaryFile
from typing import Any

import loggy
from loggy import Timer

from anchore.syft import Syft
from db.snapshot_database import SnapshotDatabase
from workers.models import NpmPackage, Dependency, SnapshotData, SbomData, DependencyData


class RepoWorker:
    """Worker for creating snapshots of a repo"""

    def __init__(self,
                 syft: Syft,
                 database: SnapshotDatabase,
                 repo_url: str,
                 branch: str,
                 cwd: str | TemporaryDirectory,
                 grype_queue: Queue[SbomData | DependencyData | None]):
        """
        Create new repo worker

        :param syft: Syft client
        :param database: Snapshot database
        :param repo_url: URL of repo to snapshot
        :param branch: Branch of the repo to get commits from
        :param cwd: Current working directory
        :param grype_queue: Queue to process with grype
        """

        self._syft = syft
        self._db = database
        self._cwd = cwd if isinstance(cwd, str) else cwd.name
        self._branch = branch
        self._node_modules = Path(f"{self._cwd}/node_modules")

        # data queues
        self._grype_queue = grype_queue

        # check for git
        try:
            git_version = self._exec(['git', '-v'], use_cwd=False, quiet=False)
            loggy.debug_info(f"Using {git_version}")
        except CalledProcessError as e:
            raise EnvironmentError("git is not installed") from e

        # check for npm
        try:
            npm_version = self._exec(['npm', '-v'], use_cwd=False, quiet=False)
            loggy.debug_info(f"Using npm version {npm_version}")
        except CalledProcessError as e:
            raise EnvironmentError("npm is not installed") from e

        # clone and setup repository
        try:
            self._exec(['git', 'clone', '--filter=blob:none', repo_url, self._cwd], quiet=False)
            self._exec(['git', 'sparse-checkout', 'set', '--no-cone', '/package.json', '/package-lock.json'],
                       cwd=self._cwd)
        except CalledProcessError as e:
            raise RuntimeError(f"Failed to checkout repo: {repo_url}") from e

    def _exec(self,
              args: list[str],
              check=True,
              quiet: bool = True,
              use_cwd: bool = True,
              **kwargs) -> None | str:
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
        self._exec(["git", "checkout", "-f", sha])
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
        timer = Timer()
        if clear_modules and self._node_modules.exists():
            shutil.rmtree(self._node_modules)
        self._exec(['npm', 'ci', '--ignore-scripts', '--omit=dev'])
        loggy.debug_info(f"Installed dependencies in {timer.format_time()}s")

    def _npm_update(self, cutoff: datetime) -> None:
        """
        Update the package-lock.json file to the latest packages as of a cutoff date

        :param cutoff: Datetime of the cutoff
        """
        timer = Timer()
        # rm old lock file iff exist
        Path(f"{self._cwd}/package-lock.json").unlink(missing_ok=True)
        # update
        self._exec(['npm', 'install', f'--before={cutoff.strftime('%Y-%m-%dT%H:%M:%SZ')}', '--package-lock-only'])
        loggy.debug_info(f"Updated lockfile in {timer.format_time()}s")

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

    def _snapshot(self) -> tuple[str, str]:
        """
        Install the packages in the current state of the repo and capture dependency details

        :returns snapshot_id, sbom_id
        """
        # init ids
        sbom_id = _create_short_id()
        snapshot_id = _create_short_id()
        # generate sbom
        self._npm_ci()
        sbom_data = self._syft.scan(self._cwd)
        self._db.insert_sbom(sbom_id, sbom_data)
        with NamedTemporaryFile("w", prefix=sbom_id[:7], suffix=".json", delete=False) as f:
            json.dump(sbom_data, f)
        self._grype_queue.put(SbomData(sbom_id, Path(f.name)))
        # add transient dependencies to scan
        for dep in _parse_dependency_tree(self._npm_ls()):
            self._grype_queue.put(DependencyData(snapshot_id, dep))
        # return ids
        return snapshot_id, sbom_id

    def start(self, start: datetime, end: datetime, interval: int) -> None:
        """
        Start taking snapshot of repos at regular intervals

        :param start: Datetime of start
        :param end: Datetime to end
        :param interval: Interval in days
        """
        cur_cutoff = start
        interval_delta = timedelta(days=interval)
        baseline_by_sha: dict[str, SnapshotData] = {}
        while cur_cutoff <= end:
            timer = Timer()
            loggy.info(f"Processing repo at {cur_cutoff.isoformat()}")
            # check out repo to interval
            sha, ts = self._checkout_at_date(cur_cutoff)
            if not sha:
                loggy.warn("No commit before cutoff, skipping", cutoff=cur_cutoff)
                cur_cutoff += interval_delta
                continue

            # baseline: the lock file as committed
            if sha in baseline_by_sha:
                loggy.warn("No changes since last baseline, using cached snapshot")
                self._db.log_repo_state(cur_cutoff, baseline_by_sha[sha].snapshot_id)
            # else log new baseline
            else:
                loggy.info("Creating new baseline snapshot", sha=sha, interval=cur_cutoff)
                snapshot_id, sbom_id = self._snapshot()
                snapshot = SnapshotData(snapshot_id, True, sha, ts, sbom_id)
                baseline_by_sha[sha] = snapshot
                self._db.insert_snapshot(cur_cutoff, snapshot)
                loggy.info(f"Added new baseline snapshot", sha=sha, interval=cur_cutoff)
                # db queue add (state_id, sha, 'baseline', cur_cutoff)

            # projected: same commit, deps updated as of the cutoff
            loggy.info("Creating new projected snapshot", sha=sha, interval=cur_cutoff)
            self._exec(['git', 'reset', '--hard', 'HEAD'])
            self._npm_update(cur_cutoff)
            snapshot_id, sbom_id = self._snapshot()
            self._db.insert_snapshot(cur_cutoff, SnapshotData(snapshot_id, False, sha, ts, sbom_id))
            loggy.info("Added new projected snapshot", sha=sha, interval=cur_cutoff)

            # increment to next interval
            cur_cutoff += interval_delta
            loggy.info(f"Processed repo at {cur_cutoff.isoformat()} in {timer.format_time()}s", sha=sha)

        loggy.warn("Completed all snapshots, poisoning queues")
        self._grype_queue.put(None)


def _parse_dependency_tree(tree: dict[str, Any]) -> list[Dependency]:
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

    # Sort by distance
    return sorted((Dependency(dist[p] + 1, p, c) for p, c in edges), key=lambda d: d.distance)


def _create_short_id() -> str:
    """
    :return: 22 uuid
    """
    return base64.urlsafe_b64encode(uuid.uuid4().bytes).rstrip(b"=").decode()
