"""
File: grype.py

Description:

@author Derek Garcia
"""
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from queue import Queue
from subprocess import TimeoutExpired

import loggy

from anchore.grype import Grype, GrypeScanFailure
from workers.models import SbomData, NpmPackage, GrypeData

DEFAULT_THREADS = 8


class GrypeWorker:
    """Grype worker to scan SBOMs and PURLs"""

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
        Start scanning Syft SBOMs as enter the queue
        """
        futures = []
        max_workers = os.cpu_count() or DEFAULT_THREADS
        loggy.debug_info(f"Starting Grype worker using {max_workers} threads")
        with ThreadPoolExecutor(max_workers=max_workers) as exe:
            # poll the queue until hit none
            while True:
                data = self._grype_queue.get()
                try:
                    # no more data
                    if data is None:
                        break
                    # submit job
                    futures.append(exe.submit(self._scan_sbom_task, data))
                finally:
                    # always mark task as done
                    self._grype_queue.task_done()

            # wait for tasks to finish
            loggy.warn("No new items to scan with with grype, flushing task queue")
            for f in as_completed(futures):
                f.result()

            # poison queue
            loggy.warn(f"All items to scanned with with grype, poisoning database queue")
            self._nvd_queue.put(None)
