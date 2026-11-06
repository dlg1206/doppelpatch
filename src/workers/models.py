"""
File: models.py

Description: Util models for data pipelines

@author Derek Garcia
"""
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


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

    def __str__(self) -> str:
        # child depends on parent
        return f"{self.child} -> {self.parent}"


#
# DB items
#
@dataclass(frozen=True)
class SnapshotData:
    """Snapshot"""
    id: str
    is_baseline: bool
    commit_sha: str
    commit_ts: datetime
    sbom_id: str


@dataclass(frozen=True)
class SbomData:
    """SBOM data"""
    id: str  # short id of sbom
    file: Path


@dataclass(frozen=True)
class GrypeData:
    """Grype data"""
    cve: str
    package: NpmPackage
