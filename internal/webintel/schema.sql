PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS http_events (
    id              INTEGER PRIMARY KEY,
    source          TEXT NOT NULL
                    CHECK (source IN ('access', 'netwatch')),
    inode           INTEGER NOT NULL,
    line_offset     INTEGER NOT NULL,
    timestamp       INTEGER NOT NULL,
    vhost           TEXT NOT NULL,
    client_ip       TEXT NOT NULL,
    method          TEXT NOT NULL,
    path            TEXT NOT NULL,
    protocol        TEXT NOT NULL,
    status          INTEGER NOT NULL
                    CHECK (status BETWEEN 100 AND 599),
    response_bytes  INTEGER NOT NULL
                    CHECK (response_bytes >= -1),
    referer         TEXT NOT NULL,
    user_agent      TEXT NOT NULL,
    has_query       INTEGER NOT NULL
                    CHECK (has_query IN (0, 1)),
    auth_failure    INTEGER NOT NULL
                    CHECK (auth_failure IN (0, 1)),
    imported_at     INTEGER NOT NULL,

    UNIQUE (source, inode, line_offset)
);

CREATE INDEX IF NOT EXISTS http_events_timestamp
    ON http_events(timestamp);

CREATE INDEX IF NOT EXISTS http_events_ip_timestamp
    ON http_events(client_ip, timestamp);

CREATE INDEX IF NOT EXISTS http_events_source_timestamp
    ON http_events(source, timestamp);

CREATE INDEX IF NOT EXISTS http_events_status_timestamp
    ON http_events(status, timestamp);

CREATE INDEX IF NOT EXISTS http_events_auth_failure
    ON http_events(client_ip, timestamp)
    WHERE auth_failure = 1;


CREATE TABLE IF NOT EXISTS stream_checkpoints (
    source          TEXT NOT NULL,
    inode           INTEGER NOT NULL,
    next_offset     INTEGER NOT NULL,
    tail_offset     INTEGER NOT NULL,
    tail            BLOB NOT NULL DEFAULT X'',
    updated_at      INTEGER NOT NULL,

    PRIMARY KEY (source, inode),

    CHECK (next_offset >= 0),
    CHECK (tail_offset >= 0),
    CHECK (tail_offset <= next_offset),
    CHECK (next_offset - tail_offset = length(tail)),
    CHECK (length(tail) <= 65536)
) WITHOUT ROWID;


CREATE TABLE IF NOT EXISTS imported_blocks (
    source          TEXT NOT NULL,
    inode           INTEGER NOT NULL,
    block_offset    INTEGER NOT NULL,
    block_size      INTEGER NOT NULL,
    sha256          TEXT NOT NULL,
    imported_at     INTEGER NOT NULL,

    PRIMARY KEY (source, inode, block_offset),

    CHECK (block_offset >= 0),
    CHECK (block_size BETWEEN 1 AND 65536),
    CHECK (length(sha256) = 64)
) WITHOUT ROWID;


CREATE TABLE IF NOT EXISTS import_statistics (
    source          TEXT PRIMARY KEY,
    blocks          INTEGER NOT NULL DEFAULT 0,
    bytes           INTEGER NOT NULL DEFAULT 0,
    lines           INTEGER NOT NULL DEFAULT 0,
    http_events     INTEGER NOT NULL DEFAULT 0,
    malformed       INTEGER NOT NULL DEFAULT 0,
    rotation        INTEGER NOT NULL DEFAULT 0,
    empty_lines     INTEGER NOT NULL DEFAULT 0,
    updated_at      INTEGER NOT NULL
) WITHOUT ROWID;

PRAGMA user_version = 1;

COMMIT;
