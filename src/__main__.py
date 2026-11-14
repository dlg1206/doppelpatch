"""
File: __main__.py
Description: Main entrypoint into fetching the data

@author Derek Garcia
"""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from queue import Queue
from tempfile import TemporaryDirectory

import dotenv
import loggy
from loggy import Timer, Level, DEFAULT_LOG_LEVEL

from anchore.grype import Grype
from anchore.syft import Syft
from db.snapshot_database import SnapshotDatabase
from workers.grype import GrypeWorker
from workers.models import SbomData, GrypeData
from workers.nvd import NvdWorker
from workers.repo import RepoWorker

PROGRAM_NAME = "dpatch"


def _execute(repo_url: str,
             branch: str,
             start: datetime,
             end: datetime,
             ss_db_path: str,
             interval: int,
             use_legacy: bool) -> None:
    """
    Execute command

    :param repo_url: URL of npm project to clone and take snapshots of
    :param branch: Branch of the repo to get commits from
    :param start: Start date of CVEs to fetch
    :param end: End date of CVEs to fetch
    :param ss_db_path: Path to the SQLite database to store results in
    :param interval: Intervals in days to take snapshots
    :param use_legacy: Use the `--legacy-peer-deps` flag (Default: False)
    """

    # create data queues
    grype_queue: Queue[SbomData | None] = Queue()
    nvd_queue: Queue[GrypeData | None] = Queue()

    # create workers
    db = SnapshotDatabase(ss_db_path)
    with TemporaryDirectory() as tmp:
        repo_worker = RepoWorker(Syft(), db, repo_url, branch, tmp, grype_queue, use_legacy)
        grype_worker = GrypeWorker(Grype(), grype_queue, nvd_queue)
        nvd_worker = NvdWorker(db, nvd_queue)
        # start the workers
        timer = Timer()
        with ThreadPoolExecutor(max_workers=3) as exe:
            futures = [
                exe.submit(repo_worker.start, start, end, interval),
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

    parser.add_argument("start_date",
                        metavar="<start-date>",
                        type=str,
                        help="Start date of repo history in MM/DD/YYYY format")
    parser.add_argument("end_date",
                        metavar="<end-date>",
                        type=str,
                        help="End date of repo history in MM/DD/YYYY format")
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
    parser.add_argument("-i", "--interval",
                        metavar="<days>",
                        type=str,
                        help="Interval to create snapshots (Default: 30 days)",
                        default=30)
    parser.add_argument("--legacy",
                        action='store_true',
                        help="Use the --legacy-peer-deps flag for npm operations")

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
        datetime.strptime(args.start_date, "%m/%d/%Y")
        .replace(hour=23, minute=59, second=59, microsecond=999000, tzinfo=timezone.utc)
    )
    end = (
        datetime.strptime(args.end_date, "%m/%d/%Y")
        .replace(hour=23, minute=59, second=59, microsecond=999000, tzinfo=timezone.utc)
    )
    if start > end:
        parser.error("start date must not be after end date")

    _execute(args.repo_url, args.branch, start, end, args.snapshot_database, args.interval, args.legacy)


if __name__ == "__main__":
    dotenv.load_dotenv()
    main()
