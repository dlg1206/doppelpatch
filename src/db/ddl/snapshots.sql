CREATE TABLE IF NOT EXISTS commits
(
    sha       TEXT PRIMARY KEY,
    commit_ts TEXT NOT NULL -- ISO 8601 UTC
);

CREATE TABLE IF NOT EXISTS sboms
(
    id   TEXT PRIMARY KEY,
    sbom TEXT NOT NULL -- zlib compressed encoded with base64
);


CREATE TABLE IF NOT EXISTS snapshots
(
    id         TEXT PRIMARY KEY,
    baseline   BOOLEAN NOT NULL,
    commit_sha TEXT    NOT NULL REFERENCES commits (sha),
    sbom_id    TEXT    NOT NULL REFERENCES sboms (id)
);

CREATE TABLE IF NOT EXISTS repo_state
(
    id                 INTEGER PRIMARY KEY,
    interval_ts        TEXT NOT NULL, -- ISO 8601 UTC
    latest_snapshot_id TEXT NOT NULL REFERENCES snapshots (id),
    -- can have duplicate snapshots
    UNIQUE (interval_ts, latest_snapshot_id)
);


-- DEPENDENCIES

CREATE TABLE IF NOT EXISTS packages
(
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL,
    version TEXT NOT NULL,
    UNIQUE (name, version)
);

-- direct relationships, snapshot agnostic
CREATE TABLE IF NOT EXISTS dependencies
(
    id        INTEGER PRIMARY KEY,
    parent_id INTEGER NOT NULL REFERENCES packages (id),
    child_id  INTEGER NOT NULL REFERENCES packages (id),
    UNIQUE (parent_id, child_id)
);

-- dependency appearances in each snapshot, can be used to build transitive dependencies
CREATE TABLE IF NOT EXISTS snapshot_dependencies
(
    id          INTEGER PRIMARY KEY,
    snapshot_id TEXT    NOT NULL REFERENCES snapshots (id),
    edge_id     INTEGER NOT NULL REFERENCES dependencies (id),
    distance    INTEGER NOT NULL, -- distance from root
    UNIQUE (snapshot_id, edge_id)
);

-- VULNERABILITIES

CREATE TABLE IF NOT EXISTS cves
(
    id           TEXT PRIMARY KEY,
    cvss_v4      TEXT,
    published_at TEXT NOT NULL -- ISO 8601 UTC
);

CREATE TABLE IF NOT EXISTS package_cves
(
    id         INTEGER PRIMARY KEY,
    cve        TEXT    NOT NULL REFERENCES cves (id),
    package_id INTEGER NOT NULL REFERENCES packages (id),
    UNIQUE (cve, package_id)
);
