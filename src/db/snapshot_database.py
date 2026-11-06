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

from workers.models import SnapshotData, Dependency, NpmPackage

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

    def insert_snapshot(self, ts: datetime, snapshot: SnapshotData, sbom: dict[str, Any]) -> None:
        """
        Insert a repo snapshot

        :param ts: Timestamp of the repo
        :param snapshot: Repo snapshot details
        :param sbom: SBOM json
        """
        # insert commit
        self.insert(Table.COMMITS, {
            'sha': snapshot.commit_sha,
            'commit_ts': snapshot.commit_ts.isoformat()
        }, or_ignore=True)
        # insert snapshot
        self.insert(Table.SNAPSHOTS, {
            'id': snapshot.id,
            'baseline': snapshot.is_baseline,
            'commit_sha': snapshot.commit_sha,
            'sbom': _dict_to_compressed_str(sbom)
        })
        # log repo state
        self.log_repo_state(ts, snapshot.id)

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

    def insert_dependency(self, snapshot_id: str, dependency: Dependency) -> None:
        """
        Insert a dependency

        :param snapshot_id: Snapshot ID dependency found in
        :param dependency: Dependency data to insert
        """

        def insert_one_package(pkg: NpmPackage) -> int:
            """
            Util internal method to guarantee a package ID

            :param pkg: npm Package
            :return: Package ID
            """
            # insert if dne
            params = {'name': pkg.name, 'version': pkg.version}
            self.insert(Table.PACKAGES, params, or_ignore=True)
            pkg_id = self.get_package_id(pkg)
            if pkg_id is None:
                # shouldn't reach here
                raise RuntimeError(f"Failed to find package ID for {pkg}")
            return pkg_id

        def insert_one_dependency() -> int:
            """
            Util internal method to guarantee a dependency ID

            :return: Dependency ID
            """
            # insert if dne
            params = {
                'parent_id': insert_one_package(dependency.parent),
                'child_id': insert_one_package(dependency.child)
            }
            self.insert(Table.DEPENDENCIES, params, or_ignore=True)
            dep_id = self.get_dependency_id(**params)
            if dep_id is None:
                # shouldn't reach here
                raise RuntimeError(f"Failed to find dependency ID for {dependency}")
            return dep_id

        # insert the dependency and snapshot
        self.insert(Table.SNAPSHOT_DEPENDENCIES, {
            'snapshot_id': snapshot_id,
            'edge_id': insert_one_dependency(),
            'distance': dependency.distance
        })

    def insert_cve(self, cve_id: str, published_at: datetime, cvss_v3_1: str | None):
        """
        Insert a new CVE

        :param cve_id: CVE
        :param published_at: Timestamp CVE was published in NVD
        :param cvss_v3_1: Optional CVSS v3.1 score
        """
        self.insert(Table.CVES, {
            'id': cve_id,
            'published_at': published_at.isoformat(),
            'cvss_v3_1': cvss_v3_1
        }, or_ignore=True)

    def get_package_id(self, pkg: NpmPackage) -> int | None:
        """
        Get id of package in the database

        :param pkg: npm Package
        :return: ID of package iff exists, None if DNE
        """
        row = self.select(Table.PACKAGES, ['id'], where_equals={'name': pkg.name, 'version': pkg.version})
        return row[0][0] if row else None

    def get_dependency_id(self, parent_id: int, child_id: int) -> int | None:
        """
        Get id of dependency in the database

        :param parent_id: ID of parent package
        :param child_id: ID of child package
        :return: ID of dependency iff exists, None if DNE
        """
        row = self.select(Table.DEPENDENCIES, ['id'],
                          where_equals={'parent_id': parent_id, 'child_id': child_id})
        return row[0][0] if row else None

    def associate_cve_package(self, cve_id: str, package: NpmPackage) -> None:
        """
        Associate a package with a CVE

        :param cve_id: CVE
        :param package: Impacted package
        """
        pkg_id = self.get_package_id(package)
        self.insert(Table.PACKAGE_CVES, {
            'cve': cve_id,
            'package_id': pkg_id
        }, or_ignore=True)


def _dict_to_compressed_str(data: dict[str, Any]) -> str:
    """
    Util method to compress SBOM data

    :param data: SBOM data
    :return: Compressed string
    """
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")  # minified
    return base64.b64encode(zlib.compress(raw, level=9)).decode("ascii")
    # undo: json.loads(zlib.decompress(base64.b64decode(s)).decode("utf-8"))
