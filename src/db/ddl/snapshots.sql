PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS commits
(
    sha          TEXT PRIMARY KEY,
    tag          TEXT,
    committed_at TEXT NOT NULL -- ISO 8601 UTC
) STRICT;

CREATE TABLE IF NOT EXISTS snapshots
(
    id          TEXT PRIMARY KEY,
    commit_sha  TEXT    NOT NULL REFERENCES commits (sha),
    is_baseline INTEGER NOT NULL CHECK (is_baseline IN (0, 1)),
    sbom_zlib   BLOB    NOT NULL -- zlib-compressed SBOM (raw bytes)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_snapshots_commit_sha ON snapshots (commit_sha);

-- one row per (interval, snapshot); duplicates of the same snapshot are allowed across intervals
CREATE TABLE IF NOT EXISTS repo_states
(
    as_of                 TEXT NOT NULL, -- ISO 8601 UTC
    baseline_snapshot_id  TEXT NOT NULL REFERENCES snapshots (id),
    projected_snapshot_id TEXT REFERENCES snapshots (id), -- NULL if skipped or failed
    PRIMARY KEY (as_of, baseline_snapshot_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_repo_states_baseline  ON repo_states (baseline_snapshot_id);
CREATE INDEX IF NOT EXISTS idx_repo_states_projected ON repo_states (projected_snapshot_id);


-- DEPENDENCIES

CREATE TABLE IF NOT EXISTS packages
(
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL,
    version TEXT NOT NULL,
    UNIQUE (name, version)
) STRICT;

-- direct parent -> child relationships, snapshot-agnostic
CREATE TABLE IF NOT EXISTS package_edges
(
    id        INTEGER PRIMARY KEY,
    parent_id INTEGER NOT NULL REFERENCES packages (id),
    child_id  INTEGER NOT NULL REFERENCES packages (id),
    UNIQUE (parent_id, child_id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_package_edges_child_id ON package_edges (child_id);

-- which edges appear in which snapshot; used to build transitive dependencies
CREATE TABLE IF NOT EXISTS snapshot_edges
(
    snapshot_id TEXT    NOT NULL REFERENCES snapshots (id),
    edge_id     INTEGER NOT NULL REFERENCES package_edges (id),
    distance    INTEGER NOT NULL CHECK (distance >= 0), -- hops from root, distance child is from root
    PRIMARY KEY (snapshot_id, edge_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_snapshot_edges_edge_id ON snapshot_edges (edge_id);


-- VULNERABILITIES

CREATE TABLE IF NOT EXISTS cves
(
    id              TEXT PRIMARY KEY, -- e.g. CVE-2024-12345
    published_at    TEXT,             -- ISO 8601 UTC
    cvss_v3_1_score REAL CHECK (cvss_v3_1_score BETWEEN 0 AND 10)
) STRICT;

CREATE TABLE IF NOT EXISTS package_cves
(
    cve_id     TEXT    NOT NULL REFERENCES cves (id),
    package_id INTEGER NOT NULL REFERENCES packages (id),
    PRIMARY KEY (cve_id, package_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_package_cves_package_id ON package_cves (package_id);