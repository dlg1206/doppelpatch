"""
File: __main__.py
Description: Main entrypoint into fetching the data

@author Derek Garcia
"""
import argparse
import re
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from functools import partial
from queue import Queue
from tempfile import TemporaryDirectory

import dotenv
import loggy
from loggy import Timer, Level, DEFAULT_LOG_LEVEL

from anchore.grype import Grype
from anchore.syft import Syft
from common.models import SbomData, GrypeData
from db.snapshot_database import SnapshotDatabase
from workers.grype import GrypeWorker
from workers.nvd import NvdWorker
from workers.repo import RepoWorker

PROGRAM_NAME = "dpatch"
DEFAULT_INTERVAL = 30


def _regex(value: str) -> re.Pattern[str]:
    """
    Util method to parse a provided value as a regex expression

    :param value: Value to parse
    :return: Complied regex pattern
    :raises ArgumentTypeError: If regex pattern is invalid
    """
    try:
        return re.compile(value)
    except re.error as e:
        raise argparse.ArgumentTypeError(f"invalid regex {value!r}: {e}")


def _execute(ss_db_path: str,
             repo_url: str,
             branch: str,
             start: datetime | None,
             end: datetime | None,
             skip_projected: bool,
             use_legacy: bool,
             install: bool,
             interval: int,
             tag_regex: re.Pattern | None) -> None:
    """
    Execute command

    :param ss_db_path: Path to the SQLite database to store results in
    :param repo_url: URL of npm project to clone and take snapshots of
    :param branch: Branch of the repo to get commits from
    :param start: Optional start date of commits to fetch, inclusive
    :param end: Optional end date of commits to fetch, inclusive
    :param skip_projected: Skip generating the projected release
    :param use_legacy: Use the `--legacy-peer-deps` flag
    :param install: Use `npm install` to generate a lockfile if one does not exist
    :param interval: Intervals in days to take snapshots
    :param tag_regex: Tag regex to use when searching for releases
    """

    # create data queues
    grype_queue: Queue[SbomData | None] = Queue()
    nvd_queue: Queue[GrypeData | None] = Queue()

    # create workers
    db = SnapshotDatabase(ss_db_path)
    with TemporaryDirectory() as tmp:
        repo_worker = RepoWorker(Syft(), db, repo_url, branch, tmp, grype_queue, skip_projected, use_legacy, install)
        grype_worker = GrypeWorker(Grype(), grype_queue, nvd_queue)
        nvd_worker = NvdWorker(db, nvd_queue)
        # start the workers
        timer = Timer()
        with ThreadPoolExecutor(max_workers=3) as exe:
            repo_job = (
                partial(repo_worker.start_releases, tag_regex, start, end)
                if tag_regex is not None
                else partial(repo_worker.start_intervals, interval, start, end)
            )
            futures = [
                exe.submit(repo_job),
                exe.submit(grype_worker.start),
                exe.submit(nvd_worker.start)
            ]
            # wait for them to finish
            for f in as_completed(futures):
                f.result()

    loggy.info(f"Completed in {timer.format_time()}s")


def main() -> None:
    """
    Parse initial arguments and execute commands
    """

    parser = ArgumentParser(
        description="Build baseline and projected SBOMs of npm projects to determine CVE introduction rates",
        prog=PROGRAM_NAME,
    )
    # logging flags
    parser.add_argument("-l", "--log-level",
                        metavar="<log level>",
                        type=Level.from_string,
                        choices=list(Level),
                        help=f"Set log level (Default: {DEFAULT_LOG_LEVEL.name}) {[l.name for l in (Level.INFO, Level.DEBUG)]}",
                        default=DEFAULT_LOG_LEVEL.name)
    parser.add_argument("-s", "--silent",
                        action="store_true",
                        help="Run in silent mode",
                        default=False)

    parser.add_argument("-sd", "--start-date",
                        metavar="<start-date>",
                        type=str,
                        help="Optional start date of repo history in MM/DD/YYYY format (utc) (Default: first commit)"
                        )
    parser.add_argument("-ed", "--end-date",
                        metavar="<end-date>",
                        type=str,
                        help="Optional end date of repo history in MM/DD/YYYY format  (utc) (Default: lastest commit)"
                        )
    parser.add_argument("repo_url",
                        metavar="<repo-url>",
                        type=str,
                        help="URL of npm project to create snapshots of")
    parser.add_argument("-b", "--branch",
                        metavar="<branch>",
                        type=str,
                        help="Target release branch to follow commits from (Default: main)",
                        default="main")

    parser.add_argument("-db", "--snapshot-database",
                        metavar="<path-to-database>",
                        type=str,
                        help="Path to SQLite database to store results in",
                        required=True)
    parser.add_argument("--skip-projected",
                        action='store_true',
                        help="Skip generating the projected releases")
    parser.add_argument("--legacy",
                        action='store_true',
                        help="Use the --legacy-peer-deps flag for npm operations")
    parser.add_argument("--install",
                        action='store_true',
                        help="Actually install dependencies if the package-lock.json file is missing")

    # either interval or release
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("-i", "--interval",
                      metavar="<days>",
                      type=int,
                      default=None,
                      help="Snapshot every <days> days (Default: 30)")
    mode.add_argument("-r", "--releases",
                      metavar="<regex>",
                      nargs="?",
                      type=_regex,
                      const=re.compile(".*"),  # value when -r is given with no regex
                      default=None,  # None means the flag was not given
                      help="Snapshot release tags instead of intervals, optionally only tags "
                           "matching <regex> (Default: all tags)")

    args = parser.parse_args()
    # set logging level
    if args.silent:
        # silent override all
        loggy.set_log_level(None)
    elif args.log_level is not None:
        # else update if option
        loggy.set_log_level(args.log_level)

    # parse args
    start = (
        datetime.strptime(args.start_date, "%m/%d/%Y").replace(tzinfo=timezone.utc)
    ) if args.start_date else None
    end = (
        datetime.strptime(args.end_date, "%m/%d/%Y")
        .replace(hour=23, minute=59, second=59, microsecond=999000, tzinfo=timezone.utc)
    ) if args.end_date else None
    if start and end and start > end:
        parser.error("start date must not be after end date")

    _execute(args.snapshot_database,
             args.repo_url, args.branch,
             start, end,
             args.skip_projected, args.legacy, args.install,
             interval=args.interval or DEFAULT_INTERVAL, tag_regex=args.releases
             )


if __name__ == "__main__":
    dotenv.load_dotenv()
    main()
