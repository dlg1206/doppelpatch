"""
File: snapshot_database.py

Description: Database for snapshot details

@author Derek Garcia
"""
import base64
import json
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any

from pydb.common.base_table import BaseTable
from pydb.sqlite import SQLiteDatabase

from workers.models import SnapshotData

DDL_LOCATION = f"{Path(__file__).resolve().parent}/ddl"


class Table(BaseTable):
    COMMITS = "commits"
    SNAPSHOTS = "snapshots"
    SBOMS = "sboms"
    REPO_STATE = "repo_state"
    PACKAGES = "packages"
    DEPENDENCIES = "dependencies"
    SNAPSHOT_DEPENDENCIES = "snapshot_dependencies"
    CVES = "cves"
    PACKAGE_CVES = "package_cves"

    def __str__(self) -> str:
        return self.value


class SnapshotDatabase(SQLiteDatabase):
    """Snapshot database"""

    def __init__(self, db_location: str, rebuild: bool = False):
        """
        Create new database interface

        :param db_location: Path to database file
        :param rebuild: Reset and rebuild the database (Default: False)
        """
        super().__init__(db_location, DDL_LOCATION, rebuild)

    def insert_sbom(self, sbom_id: str, sbom: dict[str, Any]) -> None:
        """
        Insert new SBOM

        :param sbom_id: UUID of SBOM
        :param sbom: SBOM json
        """
        self.insert(Table.SBOMS, {
            'id': sbom_id,
            'sbom': _dict_to_compressed_str(sbom)
        })

    def insert_snapshot(self, ts: datetime, snapshot: SnapshotData) -> None:
        """
        Insert a repo snapshot

        :param ts: Timestamp of the repo
        :param snapshot: Repo snapshot details
        """
        # insert commit
        self.insert(Table.COMMITS, {
            'sha': snapshot.commit_sha,
            'commit_ts': snapshot.commit_ts.isoformat()
        }, or_ignore=True)
        # insert snapshot
        self.insert(Table.SNAPSHOTS, {
            'id': snapshot.snapshot_id,
            'baseline': snapshot.is_baseline,
            'commit_sha': snapshot.commit_sha,
            'sbom_id': snapshot.sbom_id
        })
        # log repo state
        self.log_repo_state(ts, snapshot.snapshot_id)

    def log_repo_state(self, ts: datetime, snapshot_id: str) -> None:
        """
        Log the state of the repo

        :param ts: Timestamp of the repo
        :param snapshot_id: ID of latest snapshot
        """
        self.insert(Table.REPO_STATE, {
            'interval_ts': ts.isoformat(),
            'latest_snapshot_id': snapshot_id,
        })


def _dict_to_compressed_str(data: dict[str, Any]) -> str:
    """
    Util method to compress SBOM data

    :param data: SBOM data
    :return: Compressed string
    """
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")  # minified
    return base64.b64encode(zlib.compress(raw, level=9)).decode("ascii")
    # undo: json.loads(zlib.decompress(base64.b64decode(s)).decode("utf-8"))
