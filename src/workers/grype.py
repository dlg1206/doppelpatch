"""
File: grype.py

Description:

@author Derek Garcia
"""
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from queue import Queue
from subprocess import TimeoutExpired
from threading import BoundedSemaphore

import loggy

from anchore.grype import Grype, GrypeScanFailure
from common.models import SbomData, NpmPackage, GrypeData
from workers.repo import MAX_THREADS

GRYPE_THREADS = max(2, MAX_THREADS // 2)


class GrypeWorker:
    """Grype worker to scan SBOMs"""

    def __init__(self, grype: Grype, grype_queue: Queue[SbomData | None], nvd_queue: Queue[GrypeData | None]):
        """
        Create new Grype worker

        :param grype: Grype interface
        :param grype_queue: Queue of SBOM data to scan
        :param nvd_queue: Queue to send CVEs to get timestamps
        """
        self._grype = grype
        # queues
        self._grype_queue = grype_queue
        self._nvd_queue = nvd_queue

    def _scan_sbom_task(self, sbom_data: SbomData) -> None:
        """
        Scan a single SBOM

        :param sbom_data: SBOM data object
        """
        try:
            # scan with grype
            grype_results = self._grype.scan(str(sbom_data.file.resolve()))
            # parse CVEs
            for match in grype_results.get('matches', []):
                vuln = match.get('vulnerability')
                pkg = match.get('artifact')
                # skip non-cves
                if vuln['id'].startswith("CVE"):
                    self._nvd_queue.put(GrypeData(vuln['id'], NpmPackage(pkg['name'], pkg['version'])))
                else:
                    loggy.warn("Skipping non CVE advisory", advisory_id=vuln['id'])
        except GrypeScanFailure | TimeoutExpired as e:
            loggy.error(e)
        finally:
            # always rm file
            Path(sbom_data.file).unlink(missing_ok=True)

    def start(self) -> None:
        """
        Dispatch SBOMs from the queue to a pool of grype scans until poisoned
        """
        loggy.debug_info("Starting Grype worker", threads=GRYPE_THREADS)
        # caps in-flight scans so the pool's internal queue never swallows
        # the bounded grype_queue (which would defeat backpressure)
        slots = BoundedSemaphore(GRYPE_THREADS)
        errors: list[BaseException] = []

        def _on_done(fut: Future) -> None:
            """
            Frees the in-flight slot, marks the queue item as processed, and records any
            unexpected exception. Runs on the pool thread that finished the task (or on the
            dispatcher thread if the future was already done), so it must stay fast and not raise.

            :param fut: The finished scan future
            """
            slots.release()
            self._grype_queue.task_done()
            exc = fut.exception()
            if exc is not None:
                loggy.error("Grype scan task crashed", error=exc)
                errors.append(exc)

        try:
            with ThreadPoolExecutor(max_workers=GRYPE_THREADS, thread_name_prefix="grype") as pool:
                while True:
                    data = self._grype_queue.get()
                    if data is None:
                        self._grype_queue.task_done()
                        break
                    slots.acquire()  # blocks while all scans are busy
                    pool.submit(self._scan_sbom_task, data).add_done_callback(_on_done)

            if errors:
                raise errors[0]
        finally:
            # poison nvd only reached after all scans are finished
            loggy.warn("All items scanned with grype, poisoning database queue")
            self._nvd_queue.put(None)
