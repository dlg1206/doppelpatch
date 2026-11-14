"""
File: nvd.py
Description: Interface to NVD to fetch CVE details

@author Derek Garcia
"""
import os
import random
import time
from asyncio import Queue
from datetime import datetime, timedelta, timezone
from typing import Any

import loggy
import requests
from requests import Response
from requests.exceptions import ConnectionError, HTTPError, Timeout

from db.snapshot_database import SnapshotDatabase
from workers.models import GrypeData

# https://nvd.nist.gov/developers/vulnerabilities
_NVD_API_KEY_ENV = 'NVD_API_KEY'
_PUBLIC_RATE_LIMIT_SLEEP_SECONDS = 6
_AUTH_RATE_LIMIT_SLEEP_SECONDS = 0.6
_NVD_CVE_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD signals rate limiting with 403 or 429, plus the usual transient 5xx errors
_NVD_RETRYABLE_STATUS = {403, 429, 500, 502, 503, 504}
_NVD_MAX_ATTEMPTS = 5
_NVD_BASE_DELAY = 2.0  # seconds, doubled each attempt
_NVD_MAX_DELAY = 60.0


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
        self._api_key = os.getenv(_NVD_API_KEY_ENV)
        self._interval = _AUTH_RATE_LIMIT_SLEEP_SECONDS if self._api_key else _PUBLIC_RATE_LIMIT_SLEEP_SECONDS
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
            r = requests.get(_NVD_CVE_ENDPOINT, params={'cveID': cve},
                             headers=self._headers, allow_redirects=True, timeout=999)
            r.raise_for_status()
            data = r.json()
        finally:
            self._next_request_at = datetime.now() + timedelta(seconds=self._interval)

        # parse data
        cve = data['vulnerabilities'][0]['cve']
        published_at = datetime.fromisoformat(cve['published']).replace(tzinfo=timezone.utc)
        cvss_v3_1 = cve['metrics'].get('cvssMetricV31', [])
        # return cvss v3.1 if available
        return published_at, float(cvss_v3_1[0]['cvssData']['baseScore']) if cvss_v3_1 else None

    def _query_nvd(self, cve: str) -> None:
        """
        Repeatably query NVD when possible to fetch CVE details

        :param cve: CVE to get details for
        """
        error, response_for_delay = None, None
        for attempt in range(_NVD_MAX_ATTEMPTS):
            try:
                result = self._fetch_cve(cve)
            except HTTPError as e:
                response = e.response
                status = response.status_code if response is not None else None
                if status not in _NVD_RETRYABLE_STATUS:
                    # permanent failure (e.g. 404): retrying won't help
                    loggy.error("NVD fetch failed - adding empty CVE",
                                cve=cve, status_code=status,
                                url=response.url if response is not None else None)
                    self._db.insert_cve(cve, None, None)
                    return
                error, response_for_delay = e, response
            except (ConnectionError, Timeout) as e:
                status, error, response_for_delay = None, e, None
            else:
                # success - add to db
                self._db.insert_cve(cve, *result)
                loggy.info("Added new CVE", cve=cve, attempts=attempt)
                self._cve_cache.add(cve)
                return

            # retryable status - break if exceed allowed attempts
            if attempt == _NVD_MAX_ATTEMPTS - 1:
                break
            delay = _backoff_delay(attempt, response_for_delay)
            loggy.warn("NVD fetch failed - retrying", cve=cve, status_code=status,
                       attempt=attempt + 1, max_attempts=_NVD_MAX_ATTEMPTS,
                       retry_in=round(delay, 1), error=str(error))
            time.sleep(delay)

        # retries exhausted: don't cache or insert, so a later run can try again
        params = {'cve': cve, 'attempts': _NVD_MAX_ATTEMPTS}
        if error:
            params['error'] = str(error)
        loggy.error("NVD fetch failed - adding empty CVE", **params)
        self._db.insert_cve(cve, None, None)

    def _handle_grype_data(self, grype_data: GrypeData) -> None:
        """
        Handling adding vulnerability to the database

        :param grype_data: Vulnerabilty data
        """
        # fetch details from nvd if needed
        if grype_data.cve in self._cve_cache:
            loggy.debug_warn("Seen CVE, skipping NVD search", cve=grype_data.cve)
        else:
            self._query_nvd(grype_data.cve)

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


def _backoff_delay(attempt: int, response: Any) -> float:
    """
    Seconds to wait before retry number `attempt` (0-based): exponential with jitter.

    :param attempt: Attempt number
    :param response: HTTP Response, if available
    """
    # attempt to get retry after
    retry_after = None
    if isinstance(response, Response):
        retry_after = response.headers.get("Retry-After") if response is not None else None
    # use server hint if available
    if retry_after and retry_after.isdigit():
        return min(float(retry_after), _NVD_MAX_DELAY)  # server's hint wins
    # calc delay
    delay = min(_NVD_BASE_DELAY * (2 ** attempt), _NVD_MAX_DELAY)
    return delay * random.uniform(0.5, 1.0)  # jitter avoids synchronized retries
