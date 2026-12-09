"""
File: repo.py

Description: Worker for checking out versions of a repo

@author Derek Garcia
"""
import json
import os
import secrets
import shutil
import string
import subprocess
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from queue import Queue
from re import Pattern
from subprocess import CalledProcessError, TimeoutExpired
from tempfile import TemporaryDirectory, NamedTemporaryFile
from threading import Lock
from typing import Any, Iterator

import loggy
from loggy import Timer

from anchore.syft import Syft, SyftScanFailure
from common.exec_cmd import exec_cmd
from common.models import NpmPackage, NpmDependency, SbomData, TIME_FMT, Commit
from db.snapshot_database import SnapshotDatabase
from repo.repository import Repository, TargetCommit

MAX_THREADS = os.cpu_count() or 8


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


class _WorkTree:
    """Temporary Git working tree"""

    def __init__(self, work_tree_id: int, repo_dir: Path, worktrees_dir: Path):
        """
        Create new working tree

        :param work_tree_id: ID of working tree
        :param repo_dir: Path to the repo to create work trees for
        :param worktrees_dir: Root path to store working trees
        """
        self._wt_id = work_tree_id
        self._repo_dir = repo_dir
        self._path = worktrees_dir / f"wt-{work_tree_id}"
        try:
            exec_cmd(['git', 'worktree', 'add', '--detach', '--no-checkout', str(self._path)],
                     cwd=repo_dir)
            exec_cmd(['git', 'sparse-checkout', 'set', '--no-cone',
                      '/package.json', '/package-lock.json'], cwd=self._path)
        except CalledProcessError as e:
            self._close()  # don't leave a half-registered worktree behind
            raise RuntimeError(f"Failed to create working tree: {e.stderr}") from e

    def _close(self) -> None:
        """
        Cleanup and remove this working tree
        """
        exec_cmd(['git', 'worktree', 'remove', '--force', str(self._path)], cwd=self._repo_dir, check=False)
        exec_cmd(['git', 'worktree', 'prune'], cwd=self._repo_dir, check=False)

    def checkout(self, commit: Commit) -> None:
        """
        Reset to a clean state at commit

        :param commit: Commit to reset to
        """
        loggy.debug_info("Checking out commit", wt=self._wt_id, commit=commit.short, commited_at=commit.committed_at)
        exec_cmd(['git', 'checkout', '--detach', '--force', commit.sha], cwd=self._path)
        # remove any generated lock files
        exec_cmd(['git', 'clean', '-fdx'], cwd=self._path)
        loggy.debug_info("Checked out commit", wt=self._wt_id, commit=commit.short, commited_at=commit.committed_at)

    def get_missing_manifests(self) -> list[str]:
        """
        Check if package*.json files are present

        :return: Missing manifest files
        """
        return [f for f in ('package.json', 'package-lock.json') if not Path(f"{self._path}/{f}").is_file()]

    def npm_install(self, use_legacy: bool, as_of: datetime | None = None, update_only: bool = True) -> None:
        """
        Install npm packages and update the package-lock.json file to the latest packages as of a cutoff date

        :param use_legacy: Use the `--legacy-peer-deps` flag
        :param as_of: Optional datetime of the cutoff, inclusive (Default: None)
        :param update_only: Only update the lock file, do not install packages (Default: True)
        :raises ValueError: If cutoff is not timezone-aware
        :raises NpmUpdateError: If fail to update the lock file
        """
        # rm old lock file iff exist
        Path(f"{self._path}/package-lock.json").unlink(missing_ok=True)
        # rm any old dependencies iff exists
        node_modules = Path(self._path) / "node_modules"
        if node_modules.exists():
            shutil.rmtree(node_modules)
        args = [
            'npm', 'install',
            # extra requests
            '--no-audit', '--no-fund', '--no-progress',
            # safety
            '--ignore-scripts',
            # use local cache
            '--prefer-offline'
        ]
        # add cutoff if provided
        if as_of:
            args.append(f"--before={as_of.strftime("%Y-%m-%dT%H:%M:%SZ")}")
        # update only lockfile
        if update_only:
            args.append('--package-lock-only')
        # add legacy deps if using
        if use_legacy:
            args.append("--legacy-peer-deps")
        # update
        try:
            timer = Timer()
            exec_cmd(args, stdin=subprocess.DEVNULL, timeout=100, cwd=self._path)
            loggy.debug_info(f"Updated lockfile in {timer.format_time()}s")
        except (CalledProcessError, TimeoutExpired) as e:
            raise NpmUpdateError() from e

    def npm_ls(self, use_legacy: bool) -> dict[str, Any]:
        """
        Load the npm dependency tree into a dict for parsing

        :param use_legacy: Use the `--legacy-peer-deps` flag
        :return: JSON dependency tree
        :raises NpmDependencyTreeError: If fail to generate tree
        """
        args = ['npm', 'ls', '--all', '--omit=dev', '--json', '--package-lock-only']
        if use_legacy:
            args.append("--legacy-peer-deps")
        try:
            output = exec_cmd(args, quiet=False, cwd=self._path)
            if output is None:
                raise NpmDependencyTreeError()
            return json.loads(output)
        except (CalledProcessError, TimeoutExpired) as e:
            raise NpmDependencyTreeError() from e

    @property
    def path(self) -> Path:
        """Path to working tree dir"""
        return self._path

    def __enter__(self):
        """Open context"""
        return self

    def __exit__(self, *exc):
        """Remove working tree files"""
        self._close()


class RepoWorker:
    """Worker for creating snapshots of a repo"""

    def __init__(self,
                 syft: Syft,
                 database: SnapshotDatabase,
                 repo_url: str,
                 branch: str,
                 cwd: str | TemporaryDirectory,
                 grype_queue: Queue[SbomData | None],
                 skip_projected: bool = False,
                 use_legacy: bool = False,
                 generate_lock_file: bool = False):
        """
        Create new repo worker

        :param syft: Syft client
        :param database: Snapshot database
        :param repo_url: URL of repo to snapshot
        :param branch: Branch of the repo to get commits from
        :param cwd: Current working directory
        :param grype_queue: Queue to process with grype
        :param skip_projected: Skip generating the projected release (Default: False)
        :param use_legacy: Use the `--legacy-peer-deps` flag (Default: False)
        :param generate_lock_file: Use `npm install` to generate a lockfile if one does not exist (Default: False)
        """

        self._syft = syft
        self._db = database
        self._cwd = cwd if isinstance(cwd, str) else cwd.name
        self._skip_projected = skip_projected
        self._use_legacy = use_legacy
        self._generate_lock_file = generate_lock_file

        # sha:snapshot id
        self._baseline_sha_cache: dict[str, str] = dict()
        self._baseline_lock = Lock()

        if self._skip_projected:
            loggy.warn("Skipping projected releases")

        if self._use_legacy:
            loggy.warn("Using --legacy-peer-deps: peer dependencies are not installed or validated")
            loggy.warn("SBOM/vulnerability results for this project may be incomplete")

        # data queues
        self._grype_queue = grype_queue

        # check for git
        try:
            git_version = exec_cmd(['git', '-v'], quiet=False)
            loggy.debug_info(f"Using {git_version}")
        except CalledProcessError as e:
            raise EnvironmentError("git is not installed") from e

        # check for npm
        try:
            npm_version = exec_cmd(['npm', '-v'], quiet=False)
            loggy.debug_info(f"Using npm version {npm_version}")
        except CalledProcessError as e:
            raise EnvironmentError("npm is not installed") from e

        # clone and setup repository
        self._repository = Repository(repo_url, branch, self._cwd)

    def _snapshot(self,
                  wt: _WorkTree,
                  target_commit: TargetCommit,
                  baseline_snapshot_id: str | None = None,
                  **log_params) -> str:
        """
        Create and save a new snapshot

        :param wt: Current working tree to use
        :param target_commit: Target commit to snapshot
        :param baseline_snapshot_id: Optional baseline id if this is a projected snapshot (Default: None)
        :param log_params: Additional logging params
        :return: Snapshot id
        :raises NpmUpdateError: If failed to update the lock file
        :raises SyftScanFailure: If syft fails to scan
        :raises TimeoutExpired: If the syft scan exceeds max timeout
        """
        loggy.info(f"Creating new {'projected' if baseline_snapshot_id else 'baseline'} snapshot", **log_params)
        # don't update the baseline
        if not baseline_snapshot_id:
            wt.npm_install(self._use_legacy, as_of=target_commit.as_of)
        # init ids
        sbom_id = _create_short_id()
        snapshot_id = _create_short_id()
        # generate sbom
        sbom_data = self._syft.scan(str(wt.path))
        with NamedTemporaryFile("w", prefix=sbom_id, suffix=".json", delete=False) as f:
            json.dump(sbom_data, f)
        # send to grype to scan
        self._grype_queue.put(SbomData(sbom_id, Path(f.name)))
        # save the snapshot
        log_params['snapshot_id'] = snapshot_id
        self._db.insert_snapshot(snapshot_id, target_commit, sbom_data, baseline_snapshot_id)
        loggy.info(f"Added new {'projected' if baseline_snapshot_id else 'baseline'} snapshot", **log_params)
        try:
            # attempt save the packages / dependency in the db
            for dep in _parse_dependency_tree(wt.npm_ls(self._use_legacy)):
                self._db.insert_dependency(snapshot_id, dep)
            loggy.info(f"Saved {'projected' if baseline_snapshot_id else 'baseline'} snapshot dependencies", **log_params)
        except NpmDependencyTreeError:
            loggy.error(
                f"Failed to generate the dependency tree for new {'projected' if baseline_snapshot_id else 'baseline'} snapshot",
                **log_params
            )
        # always return snapshot
        return snapshot_id

    def _process_commit(self, wt: _WorkTree, target_commit: TargetCommit) -> None:
        """
        Baseline + projected snapshot for the commit that is currently checked out.

        :param wt: Current working tree to use
        :param target_commit: Target commit to snapshot
        """
        log_params = {
            k: v for k, v in (
                ('commit', target_commit.short),
                ('tag', target_commit.tag),
                ('as_of', target_commit.as_of.strftime(TIME_FMT))
            ) if v is not None
        }

        timer = Timer()
        wt.checkout(target_commit.commit)
        missing_manifests = wt.get_missing_manifests()
        if missing_manifests:
            # generate by installing packages if only missing package-lock.json
            if self._generate_lock_file and not len(set(missing_manifests) - {'package-lock.json'}):
                loggy.warn("Missing package-lock.json, attempting to generate by installing packages", **log_params)
                wt.npm_install(self._use_legacy, update_only=False)
            else:
                loggy.error("Missing required manifest files, skipping commit", **log_params, missing=missing_manifests)
                return

        loggy.info("Creating snapshots", **log_params)

        # baseline: the lock file as committed
        baseline_snapshot_id: str | None = None
        cached_snapshot_id = None
        with self._baseline_lock:
            cached_snapshot_id = self._baseline_sha_cache.get(target_commit.sha)
        if cached_snapshot_id is None:
            try:
                baseline_snapshot_id = self._snapshot(wt, target_commit, **log_params)
                with self._baseline_lock:
                    self._baseline_sha_cache[target_commit.sha] = baseline_snapshot_id
            except (NpmUpdateError, SyftScanFailure, TimeoutExpired, CalledProcessError) as e:
                loggy.error("Failed to create baseline snapshot, skipping", error=e, stderr=str(e), **log_params)
        else:
            loggy.warn("No changes since last baseline, using cached snapshot",
                       **log_params, snapshot_id=cached_snapshot_id)
            self._db.log_repo_state(target_commit.as_of, cached_snapshot_id)
            baseline_snapshot_id = cached_snapshot_id

        # projected: same commit, deps updated as of the timestamp
        if baseline_snapshot_id is None:
            loggy.error("No baseline snapshot, skipping projected snapshot", **log_params)
        elif not self._skip_projected:
            try:
                self._snapshot(wt, target_commit, baseline_snapshot_id, **log_params)
            except (NpmUpdateError, SyftScanFailure, TimeoutExpired, CalledProcessError) as e:
                loggy.error("Failed to create projected snapshot, skipping", error=e, stderr=str(e), **log_params)

        loggy.info(f"Processed commit in {timer.format_time()}s", **log_params)

    def _start(self, target_commits: list[TargetCommit]) -> None:
        """
        Internal start method that starts commit processing

        :param target_commits: Queue of commits to process and snapshot
        """
        loggy.info(f"Processing {len(target_commits)} commits using {MAX_THREADS} threads")
        with ExitStack() as stack:
            # create working trees for threads
            try:
                loggy.debug_info(f"Creating {MAX_THREADS} working trees")
                wt_dir = stack.enter_context(TemporaryDirectory(prefix="dp-working-trees"))
                trees = [
                    stack.enter_context(_WorkTree(i, Path(self._cwd), Path(wt_dir)))
                    for i in range(MAX_THREADS)
                ]
            except BaseException:
                # release the consumer so the pipeline doesn't hang
                self._grype_queue.put(None)
                raise
            wt_slots: Queue[_WorkTree] = Queue()
            for t in trees:
                wt_slots.put(t)

            def _run_job(target_commit: TargetCommit) -> None:
                """
                Internal wrapper to block until a working tree is free to use

                :param target_commit: Commit to process
                """
                wt = wt_slots.get()
                try:
                    self._process_commit(wt, target_commit)
                finally:
                    # always release the slot
                    wt_slots.put(wt)

            try:
                # queue jobs and wait for finish
                with ThreadPoolExecutor(max_workers=MAX_THREADS, thread_name_prefix="repo") as pool:
                    futures = [pool.submit(_run_job, tc) for tc in target_commits]
                    # wait until all done
                    for f in futures:
                        f.result()
            finally:
                # always release the consumer, even if a target raised
                loggy.warn("Completed all snapshots, poisoning grype queue")
                self._grype_queue.put(None)

    def _safe_partition(self, partition) -> list[TargetCommit]:
        """
        Run partitioning, poisoning the grype queue on failure so downstream workers don't block forever

        :param partition: Callable that returns the commits to process
        :return: Commits to process
        """
        try:
            return partition()
        except BaseException:
            self._grype_queue.put(None)
            raise

    def start_intervals(self, interval: int, start: datetime | None = None, end: datetime | None = None) -> None:
        """
        Create snapshot timelines using intervals

        :param interval: Interval in days
        :param start: Start date of commits to fetch, inclusive (Default: first commit)
        :param end: Rnd date of commits to fetch, inclusive (Default: latest commit)
        :return: List of targets to process
        """

        loggy.debug_info("Starting Repo worker - using intervals")
        self._start(self._safe_partition(lambda: self._repository.partition_by_interval(interval, start, end)))

    def start_releases(self, tag_regex: Pattern | None = None,
                       start: datetime | None = None,
                       end: datetime | None = None) -> None:
        """
        Create snapshot timelines using tags/ releases

        :param tag_regex: Optional tag regex to match againsts
        :param start: Optional date to get tags before, inclusive
        :param end: Optional date to get tags after, inclusive
        :return: List of targets to process
        """
        loggy.debug_info("Starting Repo worker - using tags")
        self._start(self._safe_partition(lambda: self._repository.partition_by_tag(tag_regex, start, end)))


def _parse_dependency_tree(tree: dict[str, Any]) -> list[NpmDependency]:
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
    return sorted((NpmDependency(dist[p] + 1, p, c) for p, c in edges), key=lambda d: d.distance)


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
