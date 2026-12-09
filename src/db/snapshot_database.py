"""
File: snapshot_database.py

Description: Database for snapshot details

@author Derek Garcia
"""
import json
import zlib
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import Any

from pydb.common.base_table import BaseTable
from pydb.sqlite import SQLiteDatabase

from common.models import NpmDependency, NpmPackage
from repo.repository import TargetCommit

DDL_LOCATION = f"{Path(__file__).resolve().parent}/ddl"


class Table(BaseTable):
    COMMITS = "commits"
    SNAPSHOTS = "snapshots"
    SBOMS = "sboms"
    REPO_STATES = "repo_states"
    PACKAGES = "packages"
    PACKAGE_EDGES = "package_edges"
    SNAPSHOT_EDGES = "snapshot_edges"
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
        self._lock = Lock()

    def insert_snapshot(self,
                        snapshot_id: str,
                        base_commit: TargetCommit,
                        sbom: dict[str, Any],
                        baseline_snapshot_id: str | None = None) -> None:
        """
        Insert a repo snapshot

        :param snapshot_id: ID of snapshot
        :param base_commit: Base / Target commit for this snapshot
        :param sbom: SBOM content
        :param baseline_snapshot_id: Optional baseline id if this is a projected snapshot (Default: None)
        """
        with self._lock:
            # insert commit
            self.insert(Table.COMMITS, {
                'sha': base_commit.sha,
                'tag': base_commit.tag,
                'committed_at': base_commit.commit.committed_at.isoformat()
            }, or_ignore=True)
            # insert snapshot
            self.insert(Table.SNAPSHOTS, {
                'id': snapshot_id,
                'commit_sha': base_commit.sha,
                'is_baseline': False if baseline_snapshot_id else True,
                'sbom_zlib': _dict_to_compressed_bytes(sbom)
            })
        # log repo state
        if baseline_snapshot_id:
            self.log_repo_state(base_commit.as_of, baseline_snapshot_id, snapshot_id)
        else:
            self.log_repo_state(base_commit.as_of, snapshot_id)

    def log_repo_state(self,
                       as_of: datetime,
                       baseline_snapshot_id: str,
                       projected_snapshot_id: str | None = None) -> None:
        """
        Log the state of the repo

        :param as_of: Timestamp of the observed date
        :param baseline_snapshot_id: ID of the baseline
        :param projected_snapshot_id: ID of the projected
        """
        with self._lock:
            state = {'as_of': as_of.isoformat(), 'baseline_snapshot_id': baseline_snapshot_id}
            if projected_snapshot_id is None:
                # never overwrite an existing projection with NULL
                self.insert(Table.REPO_STATES, state, or_ignore=True)
            else:
                self.upsert(Table.REPO_STATES, state, {'projected_snapshot_id': projected_snapshot_id})

    def insert_dependency(self, snapshot_id: str, dependency: NpmDependency) -> None:
        """
        Insert a dependency

        :param snapshot_id: Snapshot ID dependency found in
        :param dependency: Dependency data to insert
        """
        with self._lock:
            def insert_one_package(pkg: NpmPackage) -> int:
                """
                Util internal method to guarantee a package ID

                :param pkg: npm Package
                :return: Package ID
                :raises RuntimeError: If failed to guarantee package ID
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
                :raises RuntimeError: If failed to guarantee package ID
                """
                # insert if dne
                params = {
                    'parent_id': insert_one_package(dependency.parent),
                    'child_id': insert_one_package(dependency.child)
                }
                self.insert(Table.PACKAGE_EDGES, params, or_ignore=True)
                dep_id = self.get_dependency_id(**params)
                if dep_id is None:
                    # shouldn't reach here
                    raise RuntimeError(f"Failed to find dependency ID for {dependency}")
                return dep_id

            # insert the dependency and snapshot
            self.insert(Table.SNAPSHOT_EDGES, {
                'snapshot_id': snapshot_id,
                'edge_id': insert_one_dependency(),
                'distance': dependency.distance
            })

    def insert_cve(self, cve_id: str, published_at: datetime | None, cvss_v3_1: float | None):
        """
        Insert a new CVE

        :param cve_id: CVE
        :param published_at: Timestamp CVE was published in NVD
        :param cvss_v3_1: Optional CVSS v3.1 score
        """
        with self._lock:
            self.insert(Table.CVES, {
                'id': cve_id,
                'published_at': published_at.isoformat() if published_at else None,
                'cvss_v3_1_score': cvss_v3_1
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
        row = self.select(Table.PACKAGE_EDGES, ['id'],
                          where_equals={'parent_id': parent_id, 'child_id': child_id})
        return row[0][0] if row else None

    def associate_cve_package(self, cve_id: str, package: NpmPackage) -> None:
        """
        Associate a package with a CVE

        :param cve_id: CVE
        :param package: Impacted package
        """
        pkg_id = self.get_package_id(package)
        with self._lock:
            self.insert(Table.PACKAGE_CVES, {
                'cve_id': cve_id,
                'package_id': pkg_id
            }, or_ignore=True)


def _dict_to_compressed_bytes(data: dict[str, Any]) -> bytes:
    """
    Util method to compress SBOM data into a BLOB

    :param data: SBOM data
    :return: zlib-compressed, minified JSON bytes
    """
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")  # minified
    return zlib.compress(raw, level=9)
    # undo: json.loads(zlib.decompress(blob))
