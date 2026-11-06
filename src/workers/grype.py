"""
File: grype.py

Description:

@author Derek Garcia
"""
import os
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from queue import Queue

import loggy

from anchore.grype import Grype
from db.snapshot_database import SnapshotDatabase
from workers.models import SnapshotData, SbomData, Dependency, NpmPackage

DEFAULT_THREADS = 8

class GrypeWorker:
    """Grype worker to scan SBOMs and PURLs"""

    def __init__(self, grype: Grype,
                 database: SnapshotDatabase,
                 grype_queue: Queue[SbomData | None]):
        self._grype = grype
        self._db = database
        self._grype_queue = grype_queue

    def _scan_sbom_task(self, sbom_data: SbomData) -> None:
        try:
            self._grype.scan()
        finally:
            # always rm file
            Path(sbom_data.sbom_path).unlink(missing_ok=True)


    def start(self):

        futures = []
        with ThreadPoolExecutor(max_workers=os.cpu_count() or DEFAULT_THREADS) as exe:
            while True:
                data = self._grype_queue.get()
                try:
                    if data is None:
                        break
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
            # todo