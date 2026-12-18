const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const fetch = require('node-fetch');
const path = require('path');

const app = express();
app.use(express.json({ limit: '50kb' }));
app.use(cors());

// ═══════════════ CONFIG ═══════════════
const JWT_SECRET = process.env.JWT_SECRET || "ASXXHRAAF_JWT_SECRET_2025";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "APOSTADO99";
const XOR_KEY = 0x5A;
const DISCORD_WEBHOOK_URL = process.env.DISCORD_WEBHOOK || "";
const AUTO_BAN_ON_FLAG = true;
const MULTI_ACCOUNT_THRESHOLD = 3;
const HWID_CHANGE_THRESHOLD = 3;
const CURRENT_VERSION = "1.4.6";

const EXPECTED_EXE_HASH = "1F89E4E51D65B208321499876550F9A90D5BE80EA8F97448DE99F62D012C50A2";

const dbPath = process.env.RAILWAY_ENVIRONMENT ? '/var/data/auth.db' : './auth.db';
const db = new sqlite3.Database(dbPath);

function log(tag, msg) {
    const ts = new Date().toISOString().split('T')[1].split('.')[0];
    console.log(`[${ts}] [${tag}] ${msg}`);
}

// ═══════════════ TABLES ═══════════════
db.run(`CREATE TABLE IF NOT EXISTS apps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE,
    ownerid TEXT,
    secret TEXT,
    version TEXT,
    latest_version TEXT DEFAULT '1.4.6',
    download_url TEXT DEFAULT '',
    paused INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
)`);

db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id INTEGER,
    username TEXT,
    key TEXT UNIQUE,
    password TEXT,
    hwid TEXT,
    expiry_date TEXT,
    allowed_features TEXT DEFAULT 'all',
    detected_tools TEXT DEFAULT '',
    last_ip TEXT DEFAULT '',
    flagged INTEGER DEFAULT 0,
    banned INTEGER DEFAULT 0,
    ban_reason TEXT DEFAULT '',
    last_login DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(app_id) REFERENCES apps(id)
)`);

db.run(`CREATE TABLE IF NOT EXISTS hwid_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    hwid TEXT,
    ip TEXT,
    changed_at DATETIME DEFAULT CURRENT_TIMESTAMP
)`);

db.run(`CREATE TABLE IF NOT EXISTS hwid_bans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hwid TEXT UNIQUE,
    reason TEXT,
    banned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    banned_by TEXT DEFAULT 'auto'
)`);

db.run(`CREATE TABLE IF NOT EXISTS keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id INTEGER,
    key TEXT UNIQUE,
    expiry_date TEXT DEFAULT '',
    used INTEGER DEFAULT 0,
    used_by TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(app_id) REFERENCES apps(id)
)`);

db.run(`CREATE TABLE IF NOT EXISTS feature_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    feature TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
)`);

db.run(`CREATE TABLE IF NOT EXISTS nonces (
    nonce TEXT PRIMARY KEY,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
)`);

db.run(`ALTER TABLE users ADD COLUMN detected_tools TEXT DEFAULT ''`, () => {});
db.run(`ALTER TABLE users ADD COLUMN last_ip TEXT DEFAULT ''`, () => {});
db.run(`ALTER TABLE users ADD COLUMN flagged INTEGER DEFAULT 0`, () => {});
db.run(`ALTER TABLE users ADD COLUMN banned INTEGER DEFAULT 0`, () => {});
db.run(`ALTER TABLE users ADD COLUMN ban_reason TEXT DEFAULT ''`, () => {});
db.run(`ALTER TABLE users ADD COLUMN last_login DATETIME`, () => {});
db.run(`ALTER TABLE users ADD COLUMN allowed_features TEXT DEFAULT 'all'`, () => {});
db.run(`ALTER TABLE apps ADD COLUMN latest_version TEXT DEFAULT '1.4.6'`, () => {});
db.run(`ALTER TABLE apps ADD COLUMN download_url TEXT DEFAULT ''`, () => {});
db.run(`ALTER TABLE apps ADD COLUMN paused INTEGER DEFAULT 0`, () => {});
db.run(`ALTER TABLE keys ADD COLUMN expiry_date TEXT DEFAULT ''`, () => {});

db.get(`SELECT * FROM apps WHERE name = '4FLAG Application'`, (err, row) => {
    if (!row) {
        const newOwnerId = crypto.randomBytes(8).toString('hex').toUpperCase();
        const newSecret = crypto.randomBytes(16).toString('hex');
        db.run(`INSERT INTO apps (name, ownerid, secret, version) VALUES ('4FLAG Application', ?, ?, '1.2')`, [newOwnerId, newSecret]);
    }
});

// ═══════════════ HELPERS ═══════════════
function generateKey() { return crypto.randomBytes(16).toString('hex').toUpperCase(); }

function generateLicenseKey() {
    const hex = () => crypto.randomBytes(2).toString('hex').toUpperCase();
    return `4FLAG-${hex()}-${hex()}`;
}

function authAdmin(req, res, next) {
    const pass = req.headers['x-admin-password'];
    if (pass !== ADMIN_PASSWORD) return res.status(401).json({ error: "Unauthorized" });
    next();
}

function xorDecrypt(b64, key) {
    const bin = Buffer.from(b64, 'base64').toString('binary');
    let out = '';
    for (let i = 0; i < bin.length; i++) out += String.fromCharCode(bin.charCodeAt(i) ^ key);
    return out;
}

async function sendDiscordAlert(title, description, color = 0xFF0000) {
    if (!DISCORD_WEBHOOK_URL) return;
    try {
        await fetch(DISCORD_WEBHOOK_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ embeds: [{ title, description, color, timestamp: new Date().toISOString() }] })
        });
    } catch (e) { log("DISCORD", `Webhook error: ${e.message}`); }
}

const loginAttempts = new Map();
function rateLimit(req, res, next) {
    const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
    const now = Date.now();
    const record = loginAttempts.get(ip) || { count: 0, first: now };
    if (now - record.first > 60000) { record.count = 0; record.first = now; }
    record.count++;
    loginAttempts.set(ip, record);
    if (record.count > 15) return res.status(429).json({ error: "Too many attempts" });
    next();
}

function checkNonce(nonce) {
    return new Promise((resolve) => {
        if (!nonce) return resolve(true);
        db.get(`SELECT * FROM nonces WHERE nonce = ?`, [nonce], (err, row) => {
            if (row) return resolve(false);
            db.run(`INSERT INTO nonces (nonce) VALUES (?)`, [nonce]);
            resolve(true);
        });
    });
}
setInterval(() => {
    db.run(`DELETE FROM nonces WHERE created_at < datetime('now', '-5 minutes')`);
}, 300000);

// ═══ ENCRYPTED BODY MIDDLEWARE ═══
app.use((req, res, next) => {
    if (req.headers['x-encrypted'] === '1' && req.body && req.body.data) {
        try {
            const decrypted = xorDecrypt(req.body.data, XOR_KEY);
            req.body = JSON.parse(decrypted);
        } catch (e) {
            return res.status(400).json({ error: "Decrypt failed" });
        }
    }
    next();
});

// ═══════════════ STATIC FILES ═══════════════
app.use(express.static(__dirname));

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'login.html'));
});

// ═══════════════ PRODUCTS ACCESS ═══════════════
app.post('/api/products', (req, res) => {
    const { token } = req.body;
    if (!token) return res.status(400).json({ error: "No token" });
    try {
        const payload = jwt.verify(token, JWT_SECRET);
        db.get(`SELECT * FROM users WHERE id = ?`, [payload.uid], (err, row) => {
            if (!row || row.banned === 1) return res.status(403).json({ error: "Access denied" });

            const allowed = (row.allowed_features || "all").toLowerCase();
            const list = allowed === "all" ? ["precision", "fpsunlocker", "skin", "fullpack"]
                                           : allowed.split(',').map(s => s.trim().toLowerCase());

            const products = {
                precision:   { name: "PRECISION",    online: list.includes("precision")   || list.includes("fullpack") },
                fpsunlocker: { name: "FPS UNLOCKER", online: list.includes("fpsunlocker") || list.includes("fullpack") },
                skin:        { name: "SKIN CHANGER", online: list.includes("skin")        || list.includes("fullpack") },
                fullpack:    { name: "FULL PACK",    online: list.includes("fullpack") }
            };

            res.json({ success: true, products });
        });
    } catch (e) {
        res.status(401).json({ error: "Invalid token" });
    }
});

// ═══════════════ LOGIN ═══════════════
app.post('/api/login', rateLimit, async (req, res) => {
    const { app_name, ownerid, secret, key, password, hwid, tools = [], version, exe_hash, nonce } = req.body;

    if (!(await checkNonce(nonce))) {
        return res.status(403).json({ error: "Replay detected" });
    }

    if (exe_hash && EXPECTED_EXE_HASH !== "0000000000000000000000000000000000000000000000000000000000000000" && exe_hash.toLowerCase() !== EXPECTED_EXE_HASH.toLowerCase()) {
        return res.status(403).json({ error: "Invalid exe (modified)" });
    }

    const hwidBan = await new Promise((resolve) => {
        db.get(`SELECT * FROM hwid_bans WHERE hwid = ?`, [hwid], (err, row) => resolve(row));
    });
    if (hwidBan) {
        return res.status(403).json({ error: "HWID banned: " + hwidBan.reason });
    }

    if (!app_name || !ownerid || !secret || !key || !password || !hwid) {
        return res.status(400).json({ error: "Missing fields" });
    }

    db.get(`SELECT * FROM apps WHERE name = ? AND ownerid = ? AND secret = ?`,
        [app_name, ownerid, secret], (err, appRow) => {
        if (err) return res.status(500).json({ error: "Database error" });
        if (!appRow) return res.status(401).json({ error: "Invalid App credentials" });
        if (appRow.paused === 1) return res.status(403).json({ error: "Application is temporarily paused." });

        db.get(`SELECT * FROM users WHERE app_id = ? AND username = ? AND password = ?`,
            [appRow.id, key, password], async (err, row) => {
            if (err) return res.status(500).json({ error: "Database error" });
            if (!row) return res.status(401).json({ error: "Invalid username or password" });
            if (row.banned === 1) return res.status(403).json({ error: "Account banned: " + (row.ban_reason || "Security violation") });

            db.get(`SELECT expiry_date FROM keys WHERE key = ?`, [row.key], (err, keyRow) => {
                if (keyRow && keyRow.expiry_date) {
                    const now = new Date();
                    const expiry = new Date(keyRow.expiry_date.replace(' ', 'T') + ':00');
                    if (now > expiry) return res.status(403).json({ error: "License key has expired" });
                }

                if (row.expiry_date) {
                    const now = new Date();
                    const expiry = new Date(row.expiry_date.replace(' ', 'T') + ':00');
                    if (now > expiry) return res.status(403).json({ error: "License has expired" });
                }

                if (row.hwid === "PENDING") {
                    db.run(`UPDATE users SET hwid = ? WHERE id = ?`, [hwid, row.id]);
                    db.run(`INSERT INTO hwid_history (user_id, hwid, ip) VALUES (?, ?, ?)`, [row.id, hwid, req.ip]);
                } else if (row.hwid && row.hwid !== "NO_HWID" && row.hwid !== hwid) {
                    db.run(`INSERT INTO hwid_history (user_id, hwid, ip) VALUES (?, ?, ?)`, [row.id, hwid, req.ip]);
                    return res.status(403).json({ error: "HWID mismatch. Contact admin." });
                }

                const toolsArr = Array.isArray(tools) ? tools : [];
                const isFlagged = toolsArr.length > 0;
                const toolsStr = toolsArr.join(',');

                db.run(`UPDATE users SET last_ip = ?, flagged = ?, detected_tools = ?, last_login = CURRENT_TIMESTAMP WHERE id = ?`,
                    [req.ip, isFlagged ? 1 : 0, toolsStr, row.id]);

                if (isFlagged) {
                    db.run(`INSERT OR REPLACE INTO hwid_bans (hwid, reason, banned_by) VALUES (?, ?, 'auto')`,
                        [hwid, `Tools: ${toolsStr}`]);
                    db.run(`UPDATE users SET banned = 1, ban_reason = ? WHERE id = ?`, [`Tools: ${toolsStr}`, row.id]);
                    sendDiscordAlert("⚠️ HWID BANNED: Tools Detected",
                        `**User:** ${row.username}\n**HWID:** \`${hwid}\`\n**Tools:** ${toolsStr}\n**IP:** ${req.ip}\n**Action:** HWID BANNED (permanent)`,
                        0xFF0000);
                    return res.status(403).json({ error: "HWID banned: security tools detected" });
                }

                const token = jwt.sign(
                    { uid: row.id, app_id: appRow.id, username: row.username },
                    JWT_SECRET,
                    { expiresIn: '24h' }
                );

                res.json({
                    success: true,
                    token,
                    expiry: row.expiry_date,
                    update: { available: version && version !== appRow.latest_version, version: appRow.latest_version }
                });
            });
        });
    });
});

// ═══════════════ VERIFY ═══════════════
app.post('/api/verify', (req, res) => {
    const { token } = req.body;
    if (!token) return res.status(400).json({ error: "No token" });
    try {
        const payload = jwt.verify(token, JWT_SECRET);
        db.get(`SELECT * FROM users WHERE id = ?`, [payload.uid], (err, row) => {
            if (!row) return res.status(401).json({ valid: false });
            if (row.banned === 1) return res.status(403).json({ valid: false, banned: true });

            db.get(`SELECT * FROM hwid_bans WHERE hwid = ?`, [row.hwid], (err, hb) => {
                if (hb) return res.status(403).json({ valid: false, hwidBanned: true });
                res.json({ valid: true, username: row.username, expiry: row.expiry_date });
            });
        });
    } catch (e) {
        res.status(401).json({ valid: false, error: "Invalid token" });
    }
});

// ═══════════════ FEATURE VALIDATION ═══════════════
app.post('/api/feature', async (req, res) => {
    const { token, feature, nonce } = req.body;
    if (!token || !feature) return res.status(400).json({ allowed: false });
    if (!(await checkNonce(nonce))) return res.status(403).json({ allowed: false });

    try {
        const payload = jwt.verify(token, JWT_SECRET);
        db.get(`SELECT * FROM users WHERE id = ?`, [payload.uid], (err, row) => {
            if (!row || row.banned === 1) return res.status(403).json({ allowed: false });
            const allowed = row.allowed_features || "all";
            if (allowed !== "all") {
                const list = allowed.split(',').map(s => s.trim());
                if (!list.includes(feature)) return res.json({ allowed: false });
            }
            db.run(`INSERT INTO feature_logs (user_id, feature) VALUES (?, ?)`, [row.id, feature]);
            res.json({ allowed: true });
        });
    } catch (e) {
        res.status(401).json({ allowed: false });
    }
});

// ═══════════════ HEARTBEAT ═══════════════
app.post('/api/heartbeat', (req, res) => {
    const { token } = req.body;
    if (!token) return res.status(400).json({ error: "No token" });
    try {
        jwt.verify(token, JWT_SECRET);
        res.json({ alive: true, server_time: Date.now(), current_version: CURRENT_VERSION });
    } catch (e) {
        res.status(401).json({ alive: false });
    }
});

// ═══════════════ USERS ═══════════════
app.post('/api/generate', authAdmin, (req, res) => {
    const { app_id, username, password, expiry, hwid, allowed_features, key } = req.body;
    const newKey = key || generateKey();
    const finalPass = password ? password : "123456";
    const hwidStatus = (hwid === "1") ? "PENDING" : "NO_HWID";
    db.run(`INSERT INTO users (app_id, username, key, password, expiry_date, hwid, allowed_features) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [app_id, username, newKey, finalPass, expiry || null, hwidStatus, allowed_features || "all"], function(err) {
        if (err) return res.status(500).json({ error: "Database error: " + err.message });
        if (key) db.run(`UPDATE keys SET used = 1, used_by = ? WHERE key = ?`, [username, key]);
        res.json({ success: true, key: newKey });
    });
});

app.get('/api/admin/users/:app_id', authAdmin, (req, res) => {
    db.all(`SELECT * FROM users WHERE app_id = ? ORDER BY id DESC`, [req.params.app_id], (err, rows) => {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json(rows);
    });
});

app.post('/api/admin/delete', authAdmin, (req, res) => {
    const { id } = req.body;
    db.run(`DELETE FROM users WHERE id = ?`, [id], function(err) {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json({ success: true });
    });
});

app.post('/api/admin/reset_hwid', authAdmin, (req, res) => {
    const { id } = req.body;
    db.run(`UPDATE users SET hwid = 'PENDING' WHERE id = ?`, [id], function(err) {
        if (err) return res.status(500).json({ error: "Database error" });
        db.run(`DELETE FROM hwid_history WHERE user_id = ?`, [id]);
        res.json({ success: true });
    });
});

app.post('/api/admin/unban', authAdmin, (req, res) => {
    const { id } = req.body;
    db.run(`UPDATE users SET banned = 0, flagged = 0, ban_reason = '', detected_tools = '' WHERE id = ?`, [id], function(err) {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json({ success: true });
    });
});

app.post('/api/admin/set_features', authAdmin, (req, res) => {
    const { id, allowed_features } = req.body;
    db.run(`UPDATE users SET allowed_features = ? WHERE id = ?`, [allowed_features || "all", id], function(err) {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json({ success: true });
    });
});

// ═══════════════ KEYS ═══════════════
app.post('/api/admin/generate_key', authAdmin, (req, res) => {
    const { app_id, count, expiry } = req.body;
    if (!app_id) return res.status(400).json({ error: "app_id required" });
    const num = Math.min(Math.max(parseInt(count) || 1, 1), 50);

    const keys = [];
    let remaining = num;

    const insertNext = () => {
        if (remaining === 0) return res.json({ success: true, keys });
        const newKey = generateLicenseKey();
        db.run(`INSERT OR IGNORE INTO keys (app_id, key, expiry_date) VALUES (?, ?, ?)`,
            [app_id, newKey, expiry || ''], function(err) {
            if (!err && this.changes > 0) { keys.push(newKey); remaining--; }
            insertNext();
        });
    };
    insertNext();
});

app.get('/api/admin/keys/:app_id', authAdmin, (req, res) => {
    db.all(`SELECT * FROM keys WHERE app_id = ? ORDER BY id DESC`, [req.params.app_id], (err, rows) => {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json(rows);
    });
});

app.post('/api/admin/delete_key', authAdmin, (req, res) => {
    const { key } = req.body;
    db.run(`DELETE FROM keys WHERE key = ?`, [key], function(err) {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json({ success: true });
    });
});

app.post('/api/admin/set_key_expiry', authAdmin, (req, res) => {
    const { key, expiry } = req.body;
    if (!key) return res.status(400).json({ error: "key required" });
    db.run(`UPDATE keys SET expiry_date = ? WHERE key = ?`, [expiry || '', key], function(err) {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json({ success: true });
    });
});

// ═══════════════ HWID BANS ═══════════════
app.get('/api/admin/hwid_bans', authAdmin, (req, res) => {
    db.all(`SELECT * FROM hwid_bans ORDER BY id DESC`, [], (err, rows) => {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json(rows);
    });
});

app.post('/api/admin/unban_hwid', authAdmin, (req, res) => {
    const { hwid } = req.body;
    if (!hwid) return res.status(400).json({ error: "HWID required" });
    db.run(`DELETE FROM hwid_bans WHERE hwid = ?`, [hwid], function(err) {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json({ success: true });
    });
});

// ═══════════════ APPS ═══════════════
app.get('/api/admin/apps', authAdmin, (req, res) => {
    db.all(`SELECT * FROM apps ORDER BY id ASC`, [], (err, rows) => {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json(rows);
    });
});

app.post('/api/admin/apps', authAdmin, (req, res) => {
    const { name } = req.body;
    if (!name) return res.status(400).json({ error: "App name required" });
    const newOwnerId = crypto.randomBytes(8).toString('hex').toUpperCase();
    const newSecret = crypto.randomBytes(16).toString('hex');
    const version = "1.0";
    db.run(`INSERT INTO apps (name, ownerid, secret, version) VALUES (?, ?, ?, ?)`,
        [name, newOwnerId, newSecret, version], function(err) {
        if (err) return res.status(500).json({ error: "Database error: " + err.message });
        res.json({ success: true, id: this.lastID, ownerid: newOwnerId, secret: newSecret, version: version });
    });
});

app.post('/api/admin/apps/:id/pause', authAdmin, (req, res) => {
    const { paused } = req.body;
    db.run(`UPDATE apps SET paused = ? WHERE id = ?`, [paused ? 1 : 0, req.params.id], function(err) {
        if (err) return res.status(500).json({ error: "Database error" });
        res.json({ success: true });
    });
});

app.delete('/api/admin/apps/:app_id', authAdmin, (req, res) => {
    const app_id = req.params.app_id;
    db.run(`DELETE FROM users WHERE app_id = ?`, [app_id], function(err) {
        if (err) return res.status(500).json({ error: "Database error" });
        db.run(`DELETE FROM apps WHERE id = ?`, [app_id], function(err) {
            if (err) return res.status(500).json({ error: "Database error" });
            res.json({ success: true });
        });
    });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
    log("BOOT", `Server running on port ${PORT}`);
    log("BOOT", `Admin Password: ${ADMIN_PASSWORD}`);
});