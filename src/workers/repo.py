"""
File: repo.py

Description: Worker for checking out versions of a repo

@author Derek Garcia
"""
import json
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
from typing import Any, Iterator

import loggy
from loggy import Timer

from anchore.syft import Syft, SyftScanFailure
from db.snapshot_database import SnapshotDatabase
from workers.models import NpmPackage, Dependency, SnapshotData, SbomData

_TIME_FMT = "%Y-%m-%d %H:%M:%S"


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
        return self.sha[:7]


class NpmUpdateError(RuntimeError):
    """npm install failed"""

    def __init__(self):
        """
        Create new NpmUpdateError
        """
        super().__init__("Failed to update package-lock.json")


class NpmDependencyTreeError(RuntimeError):
    """npm ls failed"""

    def __init__(self):
        """
        Create new NpmDependencyTreeError
        """
        super().__init__("Failed generated the package dependency tree")


class RepoWorker:
    """Worker for creating snapshots of a repo"""

    def __init__(self,
                 syft: Syft,
                 database: SnapshotDatabase,
                 repo_url: str,
                 branch: str,
                 cwd: str | TemporaryDirectory,
                 grype_queue: Queue[SbomData | None],
                 use_legacy: bool = False):
        """
        Create new repo worker

        :param syft: Syft client
        :param database: Snapshot database
        :param repo_url: URL of repo to snapshot
        :param branch: Branch of the repo to get commits from
        :param cwd: Current working directory
        :param grype_queue: Queue to process with grype
        :param use_legacy: Use the `--legacy-peer-deps` flag (Default: False)
        """

        self._syft = syft
        self._db = database
        self._cwd = cwd if isinstance(cwd, str) else cwd.name
        self._branch = branch
        self._use_legacy = use_legacy

        if self._use_legacy:
            loggy.warn("Using --legacy-peer-deps: peer dependencies are not installed or validated")
            loggy.warn("SBOM/vulnerability results for this project may be incomplete")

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

    def _get_first_and_lastest_commit_ts(self) -> tuple[datetime, datetime]:
        """
        Get the end of day timestamps for the first and last commits

        :return: Datetime of first and latest commit in UTC
        :raises RuntimeError: If fail to get the git log
        """
        timestamps = self._exec(["git", "log", "--format=%cI"], quiet=False)
        # error if couldn't check out
        if not timestamps:
            raise RuntimeError("Failed to get the commit timestamps for the repository")
        # sort and return first and last
        dates = sorted(
            datetime.fromisoformat(d).astimezone(timezone.utc)
            for d in timestamps.split()
        )
        return dates[0], dates[-1]

    def _checkout_at_date(self, cutoff: datetime, last_commit: _Commit | None = None) -> _Commit:
        """
        Check out the newest commit on the tracked branch at or before `cutoff`.

        :param cutoff: Datetime of the cutoff, inclusive
        :return: The latest commit sha and timestamp as of the cutoff
        :raises RuntimeError: If cannot get the timestamp of the commit
        """
        # get sha
        sha = self._exec(
            # --first-parent ignores other branches
            ["git", "rev-list", "-n", "1", "--first-parent", f"--before={cutoff.timestamp()}", self._branch],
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
        loggy.info("Checking out commit", commit=sha[:7])
        self._exec(["git", "checkout", "-f", '--detach', sha])  # detach tells git sha is always commit, never branch
        ts = self._exec(['git', 'show', '-s', '--format=%ct', 'HEAD'], quiet=False)
        if not ts:
            raise RuntimeError(f"Failed to get commit timestamp of {sha}")
        # return new commit
        return _Commit(sha, datetime.fromtimestamp(int(ts), tz=timezone.utc))

    def _npm_update(self, cutoff: datetime) -> None:
        """
        Update the package-lock.json file to the latest packages as of a cutoff date

        :param cutoff: Datetime of the cutoff, inclusive
        :raises ValueError: If cutoff is not timezone-aware
        :raises NpmUpdateError: If fail to update the lock file
        """
        # rm old lock file iff exist
        Path(f"{self._cwd}/package-lock.json").unlink(missing_ok=True)
        # update
        before = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
        args = [
            "npm", "install",
            f"--before={before}",
            "--package-lock-only",
            # extra requests
            "--no-audit", "--no-fund", "--no-progress",
            # safety
            "--ignore-scripts",
            # use local cache
            "--prefer-offline"
        ]
        if self._use_legacy:
            args.append("--legacy-peer-deps")
        try:
            timer = Timer()
            self._exec(args, stdin=subprocess.DEVNULL, timeout=100)
            loggy.debug_info(f"Updated lockfile in {timer.format_time()}s")
        except (CalledProcessError, TimeoutExpired) as e:
            raise NpmUpdateError() from e

    def _npm_ls(self) -> dict[str, Any]:
        """
        Load the npm dependency tree into a dict for parsing

        :return: JSON dependency tree
        :raises NpmDependencyTreeError: If fail to generate tree
        """
        args = ['npm', 'ls', '--all', '--omit=dev', '--json', '--package-lock-only']
        if self._use_legacy:
            args.append("--legacy-peer-deps")
        try:
            output = self._exec(args, quiet=False)
            if output is None:
                raise NpmDependencyTreeError()
            return json.loads(output)
        except (CalledProcessError, TimeoutExpired) as e:
            raise NpmDependencyTreeError() from e

    def _create_and_save_snapshot(self,
                                  cutoff: datetime,
                                  is_baseline: bool,
                                  commit: _Commit) -> str:
        """
        Install the packages in the current state of the repo and capture dependency details

        :param cutoff: Timestamp of the repo
        :param is_baseline: If is baseline snapshot
        :param commit: Snapshot commit
        :return: snapshot id
        :raises NpmUpdateError: If failed to update the lock file
        :raises SyftScanFailure: If syft fails to scan
        :raises TimeoutExpired: If the syft scan exceeds max timeout
        """
        log_params = {'cutoff': cutoff.strftime(_TIME_FMT), 'commit': commit.short}
        loggy.info(f"Creating new {'baseline' if is_baseline else 'projected'} snapshot", **log_params)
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
        log_params['snapshot_id'] = snapshot.id
        self._db.insert_snapshot(cutoff, snapshot, sbom_data)
        loggy.info(f"Added new {'baseline' if is_baseline else 'projected'} snapshot", **log_params)
        try:
            # attempt save the packages / dependency in the db
            for dep in _parse_dependency_tree(self._npm_ls()):
                self._db.insert_dependency(snapshot_id, dep)
            loggy.info(f"Saved {'baseline' if is_baseline else 'projected'} snapshot dependencies", **log_params)
        except NpmDependencyTreeError:
            loggy.error(
                f"Failed to generate the dependency tree for new {'baseline' if is_baseline else 'projected'} snapshot",
                **log_params
            )
        # always return snapshot
        return snapshot_id

    def start(self, interval: int, start: datetime | None = None, end: datetime | None = None) -> None:
        """
        Start taking snapshot of repos at regular intervals

        :param interval: Interval in days
        :param start: Optional start date of commits to fetch, inclusive (Default: first commit)
        :param end: Optional end date of commits to fetch, inclusive (Default: latest commit)
        """
        loggy.debug_info("Starting Repo worker")
        # pre-compute cutoff dates
        first_dt, last_dt = self._get_first_and_lastest_commit_ts()
        if not start:
            loggy.debug_warn("No before date provided, using first commit", after=first_dt.strftime(_TIME_FMT))
        start_ts = _midnight_utc(start or first_dt)
        if not end:
            loggy.debug_warn("No after date provided, using latest commit", before=last_dt.strftime(_TIME_FMT))
        # ensure EOD
        end_ts = (_midnight_utc(end or last_dt)
                  .replace(hour=23, minute=59, second=59, microsecond=999000, tzinfo=timezone.utc))

        cutoffs = list(_cutoffs(start_ts, end_ts, interval))
        loggy.info("Fetching commits",
                   start_inclusive=start_ts.strftime(_TIME_FMT),
                   end_exclusive=end_ts.strftime(_TIME_FMT),
                   interval_days=interval, snapshots=len(cutoffs))

        last_commit = None
        baseline_by_sha: dict[str, str] = {}
        # for inclusive cutoffs
        for cutoff in cutoffs:
            try:
                commit = self._checkout_at_date(cutoff, last_commit)
            except RuntimeError:
                loggy.warn("No commit before cutoff, skipping", cutoff=cutoff.strftime(_TIME_FMT))
                continue
            # successful checkout
            timer = Timer()
            log_params = {'cutoff': cutoff.strftime(_TIME_FMT), 'commit': commit.short}
            # ensure both package.json files are present
            missing_manifests = self._missing_manifests()
            if missing_manifests:
                loggy.error("Missing required manifest files, skipping commit", **log_params, missing=missing_manifests)
                continue
            loggy.info(f"Processing repo", **log_params)
            # baseline: the lock file as committed
            if commit.sha in baseline_by_sha:
                loggy.warn("No changes since last baseline, using cached snapshot",
                           **log_params,
                           snapshot_id=baseline_by_sha[commit.sha])
                self._db.log_repo_state(cutoff, baseline_by_sha[commit.sha])
            # else create new baseline
            else:
                try:
                    baseline_by_sha[commit.sha] = self._create_and_save_snapshot(cutoff, True, commit)
                except (NpmUpdateError, SyftScanFailure, TimeoutExpired, CalledProcessError) as e:
                    loggy.error("Failed to create baseline snapshot, skipping",
                                execption=e, stderr=str(e), **log_params)

            # projected: same commit, deps updated as of the cutoff
            try:
                self._create_and_save_snapshot(cutoff, False, commit)
            except (NpmUpdateError, SyftScanFailure, TimeoutExpired, CalledProcessError) as e:
                loggy.error("Failed to create projected snapshot, skipping",
                            execption=e, stderr=str(e), **log_params)
            # done
            loggy.info(f"Processed repo {timer.format_time()}s", **log_params)

        # done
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


def _midnight_utc(dt: datetime) -> datetime:
    """
    Convert datetime to midnight UTC

    :param dt: Datetime to convert
    :return: datetime as midnight UTC
    """
    return dt.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)


def _cutoffs(start: datetime, end: datetime, interval: int) -> Iterator[datetime]:
    """
    Yield the exclusive cutoffs at which to snapshot the repo.

    :param start: Midnight UTC of the first day to include (inclusive)
    :param end: Midnight UTC of the day after the last day to include (inclusive)
    :param interval: Days between cutoffs, must be positive
    :return: Timezone-aware cutoffs in ascending order, each exclusive: a commit
        belongs to a snapshot if its time is strictly before the cutoff
    :raises ValueError: If interval is not positive or end is not after start
    """
    if interval < 1:
        raise ValueError(f"interval must be positive, got {interval}")
    if end <= start:
        raise ValueError(f"end ({end.isoformat()}) must be after start ({start.isoformat()})")
    cur = start + timedelta(days=1)  # end of the first day
    while cur < end:
        yield cur
        cur += timedelta(days=interval)
    # return the last ts
    yield end
