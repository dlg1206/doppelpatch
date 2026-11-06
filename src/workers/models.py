"""
File: models.py

Description: Util models for data pipelines

@author Derek Garcia
"""
from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class NpmPackage:
    """npm package"""
    name: str
    version: str

    @property
    def purl(self) -> str:
        """
        :return: PURL identifier
        """
        return f"pkg:npm/{self}"

    def __str__(self) -> str:
        return f"{self.name}@{self.version}"


@dataclass(frozen=True)
class Dependency:
    """npm dependency"""
    distance: int  # distance from the root
    parent: NpmPackage
    child: NpmPackage


#
# DB items
#
@dataclass(frozen=True)
class SnapshotData:
    """Snapshot"""
    snapshot_id: str
    is_baseline: bool
    commit_sha: str
    commit_ts: datetime
    sbom_id: str


@dataclass(frozen=True)
class SbomData:
    """SBOM data"""
    id: str  # short id of sbom
    sbom: dict[str, Any]


@dataclass(frozen=True)
class DependencyData:
    """Dependency data"""
    snapshot_id: str
    dependency: Dependency
