"""
File: models.py

Description: Util models for data pipelines

@author Derek Garcia
"""
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

TIME_FMT = "%Y-%m-%d %H:%M:%S"


@dataclass(frozen=True)
class Commit:
    """repo commit"""
    sha: str
    committed_at: datetime
    tag: str | None = None

    @property
    def short(self) -> str:
        """
        :return: Shorten 7 char commit sha
        """
        return self.sha[:7]


#
# npm
#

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
class NpmDependency:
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
