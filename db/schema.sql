CREATE TABLE audit_log (
    seq       bigint PRIMARY KEY,
    record    text NOT NULL,      -- canonical JSON, exactly the bytes that were hashed
    prev_hash text NOT NULL,
    hash      text NOT NULL
);

CREATE TABLE approvals (
    id         uuid PRIMARY KEY,
    digest     text NOT NULL,
    agent      text NOT NULL,
    server     text NOT NULL,
    tool       text NOT NULL,
    arguments  text NOT NULL,     -- canonical JSON shown to the approver, emptied once decided or expired
    status     text NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX approvals_one_open ON approvals (digest) WHERE status <> 'consumed';
CREATE INDEX approvals_unread ON approvals (expires_at) WHERE arguments <> '';

-- The definition each tool had when it was first listed. A changed one is blocked until an operator accepts it.
CREATE TABLE tool_pins (
    server  text NOT NULL,
    tool    text NOT NULL,
    sha256  text NOT NULL,
    definition text NOT NULL,     -- the trusted definition, for the operator to compare
    changed text,                 -- hash of the newest differing definition, if any
    changed_definition text,
    PRIMARY KEY (server, tool)
);

-- The application can add audit rows but never change or remove them.
GRANT SELECT, INSERT ON audit_log TO guard_app;
GRANT SELECT, INSERT, UPDATE ON approvals, tool_pins TO guard_app;
