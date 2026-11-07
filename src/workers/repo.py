"""
File: repo.py

Description: Worker for checking out versions of a repo

@author Derek Garcia
"""
import json
import os
import secrets
import string
import subprocess
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from queue import Queue
from subprocess import DEVNULL, CalledProcessError, TimeoutExpired
from tempfile import TemporaryDirectory, NamedTemporaryFile
from typing import Any

import loggy
from loggy import Timer

from anchore.syft import Syft, SyftScanFailure
from db.snapshot_database import SnapshotDatabase
from workers.models import NpmPackage, Dependency, SnapshotData, SbomData


@dataclass(frozen=True)
class _Commit:
    """repo commit"""
    sha: str
    ts: datetime

    @property
    def short(self) -> str:
        """
        :return: Shorten 7 char commit sha
        """
        return self.sha[:8]


class RepoWorker:
    """Worker for creating snapshots of a repo"""

    def __init__(self,
                 syft: Syft,
                 database: SnapshotDatabase,
                 repo_url: str,
                 branch: str,
                 cwd: str | TemporaryDirectory,
                 grype_queue: Queue[SbomData | None]):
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
            self._exec([
                'git', 'clone',
                '--filter=blob:none',
                '--no-checkout',  # skip checking out HEAD / latest commit - will almost immediately reset
                '--single-branch', '--branch', self._branch,  # only follow target / release branch
                '--no-tags',
                repo_url, self._cwd,
            ])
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
            {'stdout': DEVNULL, 'stderr': subprocess.PIPE, 'text': True}
            if quiet else
            {'capture_output': True, 'text': True}
        )
        if use_cwd:
            params['cwd'] = self._cwd

        loggy.debug_info("Running shell command", cmd=f"{' '.join(args)}")
        try:
            out = subprocess.run(args, check=check, **{**params, **kwargs})
            return None if out.stdout is None else out.stdout.strip()
        except subprocess.CalledProcessError as e:
            loggy.debug_error("Command failed",
                              cmd=' '.join(args),
                              stderr=(e.stderr or b'').decode() if isinstance(e.stderr, bytes) else e.stderr)
            raise

    def _missing_manifests(self) -> list[str]:
        """
        Check if package.json files are present
        :return: Missing manifest files
        """
        return [f for f in ('package.json', 'package-lock.json') if not Path(f"{self._cwd}/{f}").is_file()]

    def _checkout_at_date(self, cutoff: datetime, last_commit: _Commit | None = None) -> _Commit:
        """
        Checkout the repo as it was at the cutoff date

        :param cutoff: Datetime of the cutoff
        :return: The latest commit sha and timestamp as of the cutoff
        :raises RuntimeError: If cannot get the timestamp of the commit
        """
        # guard against non utc timestamps
        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=timezone.utc)
        ts_cutoff = int(cutoff.timestamp())

        # get sha
        sha = self._exec(
            # --first-parent ignores other branches
            ["git", "rev-list", "-n", "1", "--first-parent", f"--before={ts_cutoff}", self._branch],
            quiet=False
        )
        # error if couldn't check out
        if not sha:
            raise RuntimeError(f"No commit on {self._branch} before {cutoff.isoformat()}")
        # no new updates
        if last_commit and sha == last_commit.sha:
            loggy.warn("No new commits, skipping checkout", commit=last_commit.short)
            return last_commit
        # checkout if new commit
        loggy.info("Checking out commit", commit=sha[:8])
        self._exec(["git", "checkout", "-f", '--detach', sha])  # detach tells git sha is always commit, never branch
        ts = self._exec(['git', 'show', '-s', '--format=%ct', 'HEAD'], quiet=False)
        if not ts:
            raise RuntimeError(f"Failed to get commit timestamp of {sha}")
        # return new commit
        return _Commit(sha, datetime.fromtimestamp(int(ts), tz=timezone.utc))

    def _npm_update(self, cutoff: datetime) -> None:
        """
        Update the package-lock.json file to the latest packages as of a cutoff date

        :param cutoff: Datetime of the cutoff
        """
        timer = Timer()
        # rm old lock file iff exist
        Path(f"{self._cwd}/package-lock.json").unlink(missing_ok=True)
        # update
        before = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
        self._exec([
            "npm", "install",
            f"--before={before}",
            "--package-lock-only",
            # extra requests
            "--no-audit", "--no-fund", "--no-progress",
            # safety
            "--ignore-scripts",
            # use local cache
            "--prefer-offline"
        ],
            stdin=subprocess.DEVNULL,
            timeout=100,  # raises TimeoutExpired instead of hanging
            env={**os.environ, "CI": "true"},  # disables interactive behavior
        )
        loggy.debug_info(f"Updated lockfile in {timer.format_time()}s")

    def _npm_ls(self) -> dict[str, Any]:
        """
        Load the npm dependency tree into a dict for parsing

        :return: JSON dependency tree
        :raises RuntimeError: If fail to generate tree
        """
        output = self._exec(['npm', 'ls', '--all', '--omit=dev', '--json', '--package-lock-only'], quiet=False)
        if output is None:
            raise RuntimeError("Failed to load dependency tree")
        return json.loads(output)

    def _create_and_save_snapshot(self,
                                  cutoff: datetime,
                                  is_baseline: bool,
                                  commit: _Commit) -> SnapshotData:
        """
        Install the packages in the current state of the repo and capture dependency details

        :param cutoff: Timestamp of the repo
        :param is_baseline: If is baseline snapshot
        :param commit: Snapshot commit
        :return: Captured snapshot data
        :raises SyftScanFailure: If syft fails to scan
        :raises TimeoutExpired: If the syft scan exceeds max timeout
        """
        # don't update the baseline
        if not is_baseline:
            self._npm_update(cutoff)
        # init ids
        sbom_id = _create_short_id()
        snapshot_id = _create_short_id()
        sbom_data = self._syft.scan(self._cwd)
        with NamedTemporaryFile("w", prefix=sbom_id, suffix=".json", delete=False) as f:
            json.dump(sbom_data, f)
        # send to grype to scan
        self._grype_queue.put(SbomData(sbom_id, Path(f.name)))
        # save the snapshot
        snapshot = SnapshotData(snapshot_id, is_baseline, commit.short, commit.ts, sbom_id)
        self._db.insert_snapshot(cutoff, snapshot, sbom_data)
        # save the packages / dependency in the db
        for dep in _parse_dependency_tree(self._npm_ls()):
            self._db.insert_dependency(snapshot_id, dep)
        # return snapshot
        return snapshot

    def start(self, start: datetime, end: datetime, interval: int) -> None:
        """
        Start taking snapshot of repos at regular intervals

        :param start: Datetime of start
        :param end: Datetime to end
        :param interval: Interval in days
        """
        loggy.debug_info("Starting Repo worker")
        cur_cutoff = start
        last_commit = None
        baseline_by_sha: dict[str, SnapshotData] = {}
        while cur_cutoff <= end:
            timer = Timer()
            loggy.info(f"Processing repo at {cur_cutoff.strftime("%Y-%m-%d %H:%M:%S")}")
            # check out repo to interval
            commit = self._checkout_at_date(cur_cutoff, last_commit)
            if not commit:
                loggy.warn("No commit before cutoff, skipping", cutoff=cur_cutoff.strftime("%Y-%m-%d %H:%M:%S"))
                cur_cutoff += timedelta(days=interval)
                continue
            log_params = {'cutoff': cur_cutoff.strftime("%Y-%m-%d %H:%M:%S"), 'commit': commit.short}
            # ensure both package.json files are present
            missing_manifests = self._missing_manifests()
            if missing_manifests:
                loggy.error("Missing required manifest files, skipping commit", **log_params, missing=missing_manifests)
                cur_cutoff += timedelta(days=interval)
                continue

            # baseline: the lock file as committed
            if commit.sha in baseline_by_sha:
                loggy.warn("No changes since last baseline, using cached snapshot",
                           **log_params, snapshot_id=baseline_by_sha[commit.sha].id)
                self._db.log_repo_state(cur_cutoff, baseline_by_sha[commit.sha].id)
            # else create new baseline
            else:
                loggy.info("Creating new baseline snapshot", **log_params)
                try:
                    snapshot = self._create_and_save_snapshot(cur_cutoff, True, commit)
                    baseline_by_sha[commit.sha] = snapshot
                    loggy.info(f"Added new baseline snapshot", **log_params, snapshot_id=snapshot.id)
                except (SyftScanFailure, TimeoutExpired, CalledProcessError) as e:
                    loggy.error("Failed to create baseline snapshot, skipping", execption=e, **log_params)

            # projected: same commit, deps updated as of the cutoff
            loggy.info("Creating new projected snapshot", **log_params)
            try:
                snapshot = self._create_and_save_snapshot(cur_cutoff, False, commit)
                loggy.info("Added new projected snapshot", **log_params, snapshot_id=snapshot.id)
            except (SyftScanFailure, TimeoutExpired, CalledProcessError) as e:
                loggy.error("Failed to create projected snapshot, skipping", execption=e, **log_params)
            # increment to next interval
            cur_cutoff += timedelta(days=interval)
            loggy.info(f"Processed repo {timer.format_time()}s", **log_params)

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


_ALPHABET = string.ascii_letters + string.digits  # 62 chars


def _create_short_id(length: int = 8) -> str:
    """
    :return: 8 char uuid
    """
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))
