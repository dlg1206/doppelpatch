"""
File: snapshot_database.py

Description: Database for snapshot details

@author Derek Garcia
"""
from pathlib import Path

from pydb.common.base_table import BaseTable
from pydb.sqlite import SQLiteDatabase

DDL_LOCATION = f"{Path(__file__).resolve().parent}/ddl"


class Table(BaseTable):
    COMMITS = "commits"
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
    def __init__(self, db_location: str, rebuild: bool = False):
        """
        Create new database interface

        :param db_location: Path to database file
        :param rebuild: Reset and rebuild the database (Default: False)
        """
        super().__init__(db_location, DDL_LOCATION, rebuild)
