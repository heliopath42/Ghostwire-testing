CREATE TABLE IF NOT EXISTS groups (
    groupId TEXT PRIMARY KEY,
    groupName TEXT NOT NULL,
    groupDesc TEXT
);

CREATE TABLE IF NOT EXISTS users (
    userId TEXT PRIMARY KEY,
    userName TEXT NOT NULL,
    userType TEXT NOT NULL DEFAULT 'USER',
    oAuthProvider TEXT NOT NULL,
    oAuthId TEXT NOT NULL,
    isRevoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS devices (
    deviceId TEXT PRIMARY KEY,
    userId TEXT NOT NULL,
    publicKey BLOB NOT NULL,
    gwIp TEXT NOT NULL,
    publicIp TEXT,
    refreshTokenHash TEXT NOT NULL,
    accessTokenHash TEXT NOT NULL,
    firstAccessTime timestamp NOT NULL,
    lastAccessTime timestamp NOT NULL,
    userAgent TEXT NOT NULL,
    -- Reln between users and devices (one-many)
    FOREIGN KEY (userId) REFERENCES users(userId) ON DELETE CASCADE
);

-- Reln between groups and users (many-many)
CREATE TABLE IF NOT EXISTS group_users (
    group_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    PRIMARY KEY (group_id, user_id),
    FOREIGN KEY (group_id) REFERENCES groups(groupId) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(userId) ON DELETE CASCADE
);

-- Reln between groups and devices (many-many)
CREATE TABLE IF NOT EXISTS group_devices (
    group_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    PRIMARY KEY (group_id, device_id),
    FOREIGN KEY (group_id) REFERENCES groups(groupId) ON DELETE CASCADE,
    FOREIGN KEY (device_id) REFERENCES devices(deviceId) ON DELETE CASCADE
);
-- IMPORTANT NOTE: Groups can contain both devices and users
-- i.e. effective group devices = `group.devices` ∪ `group.users.devices()`

CREATE TABLE IF NOT EXISTS policies (
    policyId TEXT PRIMARY KEY,
    policyName TEXT NOT NULL,
    policyDesc TEXT,
    
    -- Sender: Request going from whom?
    senderType TEXT NOT NULL,
    senderId TEXT NOT NULL,
    
    -- Receiver: Request going to whom?
    receiverType TEXT NOT NULL,
    receiverId TEXT NOT NULL,
    
    active INTEGER NOT NULL DEFAULT 0, -- Policies are inactive by default
    
    createdTimestamp timestamp NOT NULL,
    createdBy TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    protocol TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    updatedTimestamp timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_logs (
    auditId TEXT PRIMARY KEY,
    timestamp timestamp NOT NULL,
    actorUserId TEXT,
    actorRole TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    resourceType TEXT NOT NULL,
    resourceId TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS audit_logs_timestamp_idx ON audit_logs(timestamp);
