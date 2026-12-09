"""
File: partioner.py

Description: Clone a repo and partition tree into commits to be processed

@author Derek Garcia
"""
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from queue import Queue
from re import Pattern
from subprocess import CalledProcessError, DEVNULL
from tempfile import TemporaryDirectory
from typing import Any, Iterator

import loggy

from common.models import Commit, TIME_FMT


@dataclass(frozen=True)
class TargetCommit:
    """Target commit to process"""
    commit: Commit
    as_of: datetime = None


class Repository:
    """Base repository to work from into target commits to work on"""

    def __init__(self,
                 repo_url: str,
                 branch: str,
                 cwd: str | TemporaryDirectory):
        """
        Create new root clone

        :param repo_url: URL of repo to snapshot
        :param branch: Branch of the repo to get commits from
        :param cwd: Current working directory
        """
        self._cwd = cwd if isinstance(cwd, str) else cwd.name
        self._branch = branch

        # check for git
        try:
            git_version = self._exec(['git', '-v'], use_cwd=False, quiet=False)
            loggy.debug_info(f"Using {git_version}")
        except CalledProcessError as e:
            raise EnvironmentError("git is not installed") from e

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

    def partition_by_interval(self,
                              interval: int,
                              start: datetime | None = None,
                              end: datetime | None = None) -> Queue[TargetCommit]:
        """
        Create a list of commits to process by interval

        :param interval: Interval in days
        :param start: Start date of commits to fetch, inclusive (Default: first commit)
        :param end: Rnd date of commits to fetch, inclusive (Default: latest commit)
        :return: queue of commits to process
        :raises RuntimeError: If no commits before starting cutoff date or if cannot get the timestamp of the commit
        """
        # pre-compute cutoff dates
        first_dt, last_dt = self._get_first_and_lastest_commit_ts()
        if not start:
            loggy.debug_warn("No before date provided, using first commit", after=first_dt.strftime(TIME_FMT))
        start_ts = _midnight_utc(start or first_dt)
        if not end:
            loggy.debug_warn("No after date provided, using latest commit", before=last_dt.strftime(TIME_FMT))
        # ensure EOD
        end_ts = (_midnight_utc(end or last_dt)
                  .replace(hour=23, minute=59, second=59, microsecond=999000, tzinfo=timezone.utc))

        as_of_times = list(_as_of_times(start_ts, end_ts, interval))
        loggy.info("Fetching commits",
                   start_inclusive=start_ts.strftime(TIME_FMT),
                   end_exclusive=end_ts.strftime(TIME_FMT),
                   interval_days=interval, snapshots=len(as_of_times))

        commits: Queue[TargetCommit] = Queue()
        seen_commits: dict[str, Commit] = {}
        for as_of in as_of_times:
            # get sha
            sha = self._exec(
                # --first-parent ignores other branches
                ["git", "rev-list", "-n", "1", "--first-parent", f"--before={as_of.timestamp()}", self._branch],
                quiet=False
            )
            # error if couldn't check out
            if not sha:
                raise RuntimeError(f"No commit on {self._branch} before {as_of.isoformat()}")

            # no new updates, queue with new cutoff
            if sha in seen_commits:
                commit = seen_commits[sha]
                loggy.warn("No new commits since last interval", as_of=as_of.strftime(TIME_FMT),
                           latest_commit=commit.short)
                commits.put(TargetCommit(seen_commits[sha], as_of))
                continue

            # else create commit
            ts = self._exec(['git', 'show', '-s', '--format=%ct', sha], quiet=False)
            if not ts:
                raise RuntimeError(f"Failed to get commit timestamp of {sha}")
            seen_commits[sha] = Commit(sha, datetime.fromtimestamp(int(ts), tz=timezone.utc))  # tag as seen
            commits.put(TargetCommit(seen_commits[sha], as_of))

        # list of commits to process
        loggy.info(f"Found {commits.qsize()} commits to process")
        return commits

    def partition_by_tag(self,
                         tag_regex: Pattern | None,
                         start: datetime | None,
                         end: datetime | None) -> Queue[TargetCommit]:
        """
        Create a list of commits to process by tag / release

        :param tag_regex: Optional tag regex to match againsts
        :param start: Optional date to get tags before, inclusive
        :param end: Optional date to get tags after, inclusive
        :return: List of valid tag commits ordered from oldest to newest to process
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

        commits: Queue[TargetCommit] = Queue()
        seen_sha: set[str] = set()
        for line in out.splitlines():
            name, obj, peeled_obj, ts, peeled_ts = line.split("\t")
            sha = peeled_obj or obj

            # reject if not match tag regex, if using
            if tag_regex and not tag_regex.search(name):
                loggy.debug_warn("Dropping tag", tag=name, reason="Fails regex")
                continue

            # several tags can point at one commit
            if sha in seen_sha:
                loggy.warn("Tag points at an already processed commit, skipping", ref=name, commit=sha[:7])
                continue
            seen_sha.add(sha)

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
            # since targeting a release, as_of == commit ts
            commits.put(TargetCommit(Commit(sha, dt, tag=name), dt))

        return commits


def _midnight_utc(dt: datetime) -> datetime:
    """
    Convert datetime to midnight UTC

    :param dt: Datetime to convert
    :return: datetime as midnight UTC
    """
    return dt.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)


def _as_of_times(start: datetime, end: datetime, interval: int) -> Iterator[datetime]:
    """
    Yield the as_of timestamps at which to snapshot the repo.

    :param start: Midnight UTC of the first day to include (inclusive)
    :param end: Midnight UTC of the day after the last day to include
    :param interval: Days between as_of timestamps, must be positive
    :return: Timezone-aware as_of timestamps in ascending order. Each is an
        exclusive upper bound: a commit belongs to a snapshot if its time is
        strictly before as_of. The last value is always `end`, so the final
        step may be shorter than `interval`.
    :raises ValueError: If interval is not positive, end is not after start,
        or either datetime is naive
    """
    if interval < 1:
        raise ValueError(f"interval must be positive, got {interval}")
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("start and end must be timezone-aware")
    if end <= start:
        raise ValueError(f"end ({end.isoformat()}) must be after start ({start.isoformat()})")
    cur = start + timedelta(days=1)  # end of the first day
    while cur < end:
        yield cur
        cur += timedelta(days=interval)
    yield end
