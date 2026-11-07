"""
File: nvd.py
Description: Interface to NVD to fetch CVE details

@author Derek Garcia
"""
import os
import time
from asyncio import Queue
from datetime import datetime, timedelta, timezone

import loggy
import requests
from loggy import Timer
from requests import HTTPError

from db.snapshot_database import SnapshotDatabase
from workers.models import GrypeData

# https://nvd.nist.gov/developers/vulnerabilities
NVD_API_KEY_ENV = 'NVD_API_KEY'
PUBLIC_RATE_LIMIT_SLEEP_SECONDS = 6
AUTH_RATE_LIMIT_SLEEP_SECONDS = 0.6
NVD_CVE_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NvdWorker:
    """API client for NVD"""

    def __init__(self, database: SnapshotDatabase, nvd_queue: Queue[GrypeData | None]) -> None:
        """
        Create new NVD Worker

        :param database: Database to save vulnerability data to
        :param nvd_queue: Queue to poll CVEs to fetch from
        """
        self._db = database
        self._nvd_queue = nvd_queue
        self._headers = {}
        # determine sleep if key is available
        self._api_key = os.getenv(NVD_API_KEY_ENV)
        self._interval = AUTH_RATE_LIMIT_SLEEP_SECONDS if self._api_key else PUBLIC_RATE_LIMIT_SLEEP_SECONDS
        if self._api_key:
            loggy.info("Using NVD API Key")
            self._headers["apiKey"] = self._api_key
        else:
            loggy.warn("Not using NVD API Key, this will affect query time")

        self._next_request_at = datetime.now() + timedelta(seconds=self._interval)
        self._cve_cache: set[str] = set()

    def _wait(self) -> None:
        """
        Wait to respect NVD rate limit
        """
        delay = (self._next_request_at - datetime.now()).total_seconds()
        if delay > 0:
            time.sleep(delay)

    def _fetch_cve(self, cve: str) -> tuple[datetime, float | None]:
        """
        Fetch CVE from NVD

        :param cve: CVE to fetch
        :return: Datetime CVE published, cvss v3.1 if available
        """
        # respect rate limit
        self._wait()
        try:
            # fetch cve
            timer = Timer()
            r = requests.get(NVD_CVE_ENDPOINT,
                             params={'cveID': cve}, headers=self._headers, allow_redirects=True, timeout=999)
            r.raise_for_status()
            data = r.json()
            # loggy.debug_info(f"Queried NVD in {timer.format_time()}s", url=r.url)
        finally:
            self._next_request_at = datetime.now() + timedelta(seconds=self._interval)

        # parse data
        cve = data['vulnerabilities'][0]['cve']
        published_at = datetime.fromisoformat(cve['published']).replace(tzinfo=timezone.utc)
        cvss_v3_1 = cve['metrics'].get('cvssMetricV31', [])
        # return cvss v3.1 if available
        return published_at, float(cvss_v3_1[0]['cvssData']['baseScore']) if cvss_v3_1 else None

    def _handle_grype_data(self, grype_data: GrypeData) -> None:
        """
        Handling adding vulnerability to the database

        :param grype_data: Vulnerabilty data
        """
        # fetch details from nvd if needed
        if grype_data.cve in self._cve_cache:
            loggy.debug_warn("Seen CVE, skipping NVD search", cve=grype_data.cve)
        else:
            try:
                self._db.insert_cve(grype_data.cve, *self._fetch_cve(grype_data.cve))
                loggy.info("Added new cve", cve=grype_data.cve)
                self._cve_cache.add(grype_data.cve)
            except HTTPError as e:
                status = e.response.status_code if e.response is not None else None
                loggy.error("NVD fetch failed - adding empty CVE",
                            cve=grype_data.cve,
                            status_code=status,
                            url=e.response.url if e.response is not None else None)
                self._db.insert_cve(grype_data.cve, None, None)

            # associate cve
            self._db.associate_cve_package(grype_data.cve, grype_data.package)

    def start(self) -> None:
        """
        Fetch CVE data from NVD
        """
        loggy.debug_info("Starting NVD worker")
        # poll the queue until hit none
        while True:
            data = self._nvd_queue.get()
            try:
                # no more data
                if data is None:
                    break
                # submit job
                self._handle_grype_data(data)
            finally:
                # always mark task as done
                self._nvd_queue.task_done()

        # poison queues
        loggy.warn(f"All CVEs fetched from NVD, exiting")
