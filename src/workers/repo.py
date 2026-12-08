"""
File: repo.py

Description: Worker for checking out versions of a repo

@author Derek Garcia
"""
import json
import secrets
import shutil
import string
import subprocess
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from queue import Queue
from re import Pattern
from subprocess import DEVNULL, CalledProcessError, TimeoutExpired
from tempfile import TemporaryDirectory, NamedTemporaryFile
from typing import Any, Iterator, Iterable

import loggy
from loggy import Timer

from anchore.syft import Syft, SyftScanFailure
from db.snapshot_database import SnapshotDatabase
from common.models import NpmPackage, NpmDependency, SnapshotData, SbomData

_TIME_FMT = "%Y-%m-%d %H:%M:%S"
DEFAULT_INTERVAL = 30


@dataclass(frozen=True)
class _Commit:
    """repo commit"""
    sha: str
    ts: datetime
    tag: str | None = None

    @property
    def short(self) -> str:
        """
        :return: Shorten 7 char commit sha
        """
        return self.sha[:7]


type _Target = tuple[datetime, _Commit, dict]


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
        :param use_legacy: Use the `--legacy-peer-deps` flag (Default: False)
        :param generate_lock_file: Use `npm install` to generate a lockfile if one does not exist (Default: False)
        """

        self._syft = syft
        self._db = database
        self._cwd = cwd if isinstance(cwd, str) else cwd.name
        self._branch = branch
        self._use_legacy = use_legacy
        self._generate_lock_file = generate_lock_file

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

    def _get_tag_commits(self, tag_regex: Pattern | None = None,
                         start: datetime | None = None,
                         end: datetime | None = None) -> list[_Commit]:
        """
        Fetch tags to create snapshots from

        :param tag_regex: Optional tag regex to match againsts (Default: None)
        :param start: Optional date to get tags before, inclusive (Default: None)
        :param end: Optional date to get tags after, inclusive (Default: None)
        :return: List of valid tag commits ordered from oldest to newest
        :raises ValueError: If start or end do not have time zones
        :raises RuntimeError: If could not fetch tags
        """
        if (start and start.tzinfo is None) or (end and end.tzinfo is None):
            raise ValueError("start and end must be timezone-aware")

        # %(*...) fields peel annotated tags to the commit; they're empty for lightweight tags
        fmt = "%(refname:short)\t%(objectname)\t%(*objectname)\t%(committerdate:unix)\t%(*committerdate:unix)"
        out = self._exec(["git", "for-each-ref", "refs/tags", f"--format={fmt}"], quiet=False)
        if not out:
            raise RuntimeError("Failed to get tags")

        tagged_commits: list[_Commit] = []
        for line in out.splitlines():
            name, obj, peeled_obj, ts, peeled_ts = line.split("\t")
            sha = peeled_obj or obj
            # reject if not match tag regex, if using
            if tag_regex and not tag_regex.search(name):
                loggy.debug_warn("Dropping tag", tag=name, reason="Fails regex")
                continue
            # for annotated tags, the peeled value is the commit's date; otherwise the ref is the commit
            commit_ts = int(peeled_ts or ts)
            dt = datetime.fromtimestamp(commit_ts, tz=timezone.utc)
            # reject if outside timeframe, if using
            if start and dt < start:
                loggy.debug_warn("Dropping tag", tag=name, reason="Before start date")
                continue
            if end and dt > end:
                loggy.debug_warn("Dropping tag", tag=name, reason="After end date")
                continue
            # valid
            loggy.debug_info("Add new tag", tag=name)
            tagged_commits.append(_Commit(sha, dt, tag=name))

        # sort by commits time asec
        return sorted(tagged_commits, key=lambda c: c.ts)

    def _checkout_commit(self, sha: str) -> _Commit:
        """
        Check out a commit

        :param sha: commit sha
        :return: The latest commit sha and timestamp as of the cutoff
        :raises RuntimeError: If cannot get the timestamp of the commit
        """
        # checkout if new commit
        loggy.info("Checking out commit", commit=sha[:7])
        self._exec(["git", "checkout", "-f", '--detach', sha])  # detach tells git sha is always commit, never branch
        self._exec(["git", "clean", "-fdx", "--", "package-lock.json"])  # remove any generated lock files
        ts = self._exec(['git', 'show', '-s', '--format=%ct', 'HEAD'], quiet=False)
        if not ts:
            raise RuntimeError(f"Failed to get commit timestamp of {sha}")
        # return new commit
        return _Commit(sha, datetime.fromtimestamp(int(ts), tz=timezone.utc))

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
        # checkout commit
        return self._checkout_commit(sha)

    def _npm_install(self, cutoff: datetime | None = None, update_only: bool = True) -> None:
        """
        Install npm packages and update the package-lock.json file to the latest packages as of a cutoff date

        :param cutoff: Optional datetime of the cutoff, inclusive (Default: None)
        :param update_only: Only update the lock file (Default: True)
        :raises ValueError: If cutoff is not timezone-aware
        :raises NpmUpdateError: If fail to update the lock file
        """
        # rm old lock file iff exist
        Path(f"{self._cwd}/package-lock.json").unlink(missing_ok=True)
        # rm any old dependencies iff exists
        node_modules = Path(self._cwd) / "node_modules"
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
        if cutoff:
            args.append(f"--before={cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")}")
        # update only lockfile
        if update_only:
            args.append('--package-lock-only')
        # add legacy deps if using
        if self._use_legacy:
            args.append("--legacy-peer-deps")
        # update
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
        if commit.tag:
            log_params['red'] = commit.tag
        loggy.info(f"Creating new {'baseline' if is_baseline else 'projected'} snapshot", **log_params)
        # don't update the baseline
        if not is_baseline:
            self._npm_install(cutoff)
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

    # ---- shared per-snapshot work ------------------------------------------------

    def _run(self, targets: Iterable[_Target]) -> None:
        """
        Snapshot every target

        :param targets: Collection of targets to snapshot
        """
        baseline_by_sha: dict[str, str] = {}
        try:
            for as_of, commit, extra in targets:
                self._snapshot(as_of, commit, baseline_by_sha, {**extra, "commit": commit.short})
        finally:
            # always release the consumer, even if a target raised
            loggy.warn("Completed all snapshots, poisoning queues")
            self._grype_queue.put(None)

    def _snapshot(self,
                  as_of: datetime,
                  commit: _Commit,
                  baseline_by_sha: dict[str, str],
                  log_params: dict) -> None:
        """
        Baseline + projected snapshot for the commit that is currently checked out.

        :param as_of: The snapshot timestamp
        :param commit: Current commit
        :param baseline_by_sha: Cached baseline snapshots
        :param log_params: Additional details to include with log messages
        """
        timer = Timer()
        missing_manifests = self._missing_manifests()
        if missing_manifests:
            # generate by installing packages if only missing package-lock.json
            if self._generate_lock_file and not len(set(missing_manifests) - {'package-lock.json'}):
                loggy.warn("Missing package-lock.json, attempting to generate by installing packages", **log_params)
                self._npm_install(update_only=False)
            else:
                loggy.error("Missing required manifest files, skipping commit", **log_params, missing=missing_manifests)
                return

        loggy.info("Processing repo", **log_params)

        # baseline: the lock file as committed
        if commit.sha in baseline_by_sha:
            loggy.warn("No changes since last baseline, using cached snapshot",
                       **log_params, snapshot_id=baseline_by_sha[commit.sha])
            self._db.log_repo_state(as_of, baseline_by_sha[commit.sha])
        else:
            try:
                baseline_by_sha[commit.sha] = self._create_and_save_snapshot(as_of, True, commit)
            except (NpmUpdateError, SyftScanFailure, TimeoutExpired, CalledProcessError) as e:
                loggy.error("Failed to create baseline snapshot, skipping",
                            error=e, stderr=str(e), **log_params)

        # projected: same commit, deps updated as of the timestamp
        try:
            self._create_and_save_snapshot(as_of, False, commit)
        except (NpmUpdateError, SyftScanFailure, TimeoutExpired, CalledProcessError) as e:
            loggy.error("Failed to create projected snapshot, skipping",
                        error=e, stderr=str(e), **log_params)

        loggy.info(f"Processed repo {timer.format_time()}s", **log_params)

    # ---- the two modes: only target generation differs ---------------------------

    def _interval_targets(self,
                          interval: int,
                          start: datetime | None,
                          end: datetime | None) -> Iterator[_Target]:
        """
        Create targets using intervals

        :param interval: Interval in days
        :param start: Start date of commits to fetch, inclusive (Default: first commit)
        :param end: Rnd date of commits to fetch, inclusive (Default: latest commit)
        :return: List of targets to process
        """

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
        for cutoff in cutoffs:
            try:
                commit = self._checkout_at_date(cutoff, last_commit)
            except RuntimeError:
                loggy.warn("No commit before cutoff, skipping", cutoff=cutoff.strftime(_TIME_FMT))
                continue
            last_commit = commit
            # the checkout is done before the yield, and the consumer finishes the
            # snapshot before the generator resumes, so the working tree is never stale
            yield cutoff, commit, {"cutoff": cutoff.strftime(_TIME_FMT)}

    def _release_targets(self,
                         tag_regex: Pattern | None,
                         start: datetime | None,
                         end: datetime | None) -> Iterator[_Target]:
        """
        Create targets using tags / releases

        :param tag_regex: Optional tag regex to match againsts
        :param start: Optional date to get tags before, inclusive
        :param end: Optional date to get tags after, inclusive
        :return: List of targets to process
        """
        seen: set[str] = set()
        commits = self._get_tag_commits(tag_regex, start, end)
        loggy.info(f"Found {len(commits)} refs to process")
        for commit in commits:
            if commit.sha in seen:  # several tags can point at one commit
                loggy.warn("Tag points at an already processed commit, skipping",
                           ref=commit.tag, commit=commit.short)
                continue
            seen.add(commit.sha)
            self._checkout_commit(commit.sha)
            yield commit.ts, commit, {"timestamp": commit.ts.strftime(_TIME_FMT), "ref": commit.tag}

    def start_intervals(self, interval: int, start: datetime | None = None, end: datetime | None = None) -> None:
        """
        Create snapshot timelines using intervals

        :param interval: Interval in days
        :param start: Start date of commits to fetch, inclusive (Default: first commit)
        :param end: Rnd date of commits to fetch, inclusive (Default: latest commit)
        :return: List of targets to process
        """

        loggy.debug_info("Starting Repo worker - using intervals")
        self._run(self._interval_targets(interval, start, end))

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
        self._run(self._release_targets(tag_regex, start, end))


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
