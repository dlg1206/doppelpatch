"""
File: models.py

Description: Util models for data pipelines

@author Derek Garcia
"""
from dataclasses import dataclass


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
