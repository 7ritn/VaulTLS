-- Only the SHA-256 hash of a token is stored. Timestamps are in milliseconds.
CREATE TABLE api_tokens (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    created_on INTEGER NOT NULL,
    expires_on INTEGER NOT NULL,
    last_used_on INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
