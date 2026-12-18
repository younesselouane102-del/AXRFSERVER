const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const fetch = require('node-fetch');
const fs = require('fs');
const path = require('path');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '50kb' }));
app.use(cors());

// ═══════════════ CONFIG ═══════════════
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const XOR_KEY = Number(process.env.XOR_KEY || 0x5A);
const DISCORD_WEBHOOK_URL = process.env.DISCORD_WEBHOOK || '';
const CURRENT_VERSION = process.env.CURRENT_VERSION || '1.4.6';
const EXPECTED_EXE_HASH = (process.env.EXPECTED_EXE_HASH || '').toLowerCase();
const BUILDS_DIR = process.env.BUILDS_DIR || path.join(__dirname, 'builds');

const TIER_BUILDS = {
    lite: ['lite'],
    pro: ['lite', 'pro'],
    full: ['lite', 'pro', 'full'],
};

const dbPath = process.env.RAILWAY_ENVIRONMENT ? '/var/data/auth.db' : './auth.db';
const db = new sqlite3.Database(dbPath);

function log(tag, msg) {
    const ts = new Date().toISOString().split('T')[1].split('.')[0];
    console.log(`[${ts}] [${tag}] ${msg}`);
}

function audit(event, meta = {}) {
    const id = crypto.randomUUID();
    db.run(`INSERT INTO audit_logs (id, event, meta_json) VALUES (?, ?, ?)`, [id, event, JSON.stringify(meta)]);
}

function getAsync(sql, params = []) {
    return new Promise((resolve, reject) => db.get(sql, params, (err, row) => err ? reject(err) : resolve(row)));
}
function runAsync(sql, params = []) {
    return new Promise((resolve, reject) => db.run(sql, params, function (err) { err ? reject(err) : resolve(this); }));
}

// ═══════════════ TABLES ═══════════════
db.serialize(() => {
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
        tier TEXT DEFAULT 'lite',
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

    db.run(`CREATE TABLE IF NOT EXISTS sessions (
        jti TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        app_id INTEGER NOT NULL,
        hwid TEXT DEFAULT '',
        expires_at INTEGER NOT NULL,
        revoked INTEGER DEFAULT 0
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        event TEXT NOT NULL,
        meta_json TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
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

    db.run(`ALTER TABLE users ADD COLUMN tier TEXT DEFAULT 'lite'`, () => {});
});

// ═══════════════ HELPERS ═══════════════
function generateKey() { return crypto.randomBytes(16).toString('hex').toUpperCase(); }
function generateLicenseKey() {
    const hex = () => crypto.randomBytes(2).toString('hex').toUpperCase();
    return `4FLAG-${hex()}-${hex()}`;
}

function authAdmin(req, res, next) {
    if (!ADMIN_PASSWORD) return res.status(503).json({ error: 'Admin password not configured' });
    const pass = req.headers['x-admin-password'];
    if (!pass || pass !== ADMIN_PASSWORD) return res.status(401).json({ error: 'Unauthorized' });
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
    } catch (e) { log('DISCORD', `Webhook error: ${e.message}`); }
}

const loginAttempts = new Map();
function rateLimit(req, res, next) {
    const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
    const now = Date.now();
    const record = loginAttempts.get(ip) || { count: 0, first: now };
    if (now - record.first > 60000) { record.count = 0; record.first = now; }
    record.count++;
    loginAttempts.set(ip, record);
    if (record.count > 15) return res.status(429).json({ error: 'Too many attempts' });
    next();
}

function checkNonce(nonce) {
    return new Promise((resolve) => {
        if (!nonce) return resolve(true);
        db.get(`SELECT nonce FROM nonces WHERE nonce = ?`, [nonce], (err, row) => {
            if (row) return resolve(false);
            db.run(`INSERT INTO nonces (nonce) VALUES (?)`, [nonce]);
            resolve(true);
        });
    });
}
setInterval(() => {
    db.run(`DELETE FROM nonces WHERE created_at < datetime('now', '-5 minutes')`);
}, 300000);

app.use((req, res, next) => {
    if (req.headers['x-encrypted'] === '1' && req.body && req.body.data) {
        try {
            req.body = JSON.parse(xorDecrypt(req.body.data, XOR_KEY));
        } catch (e) {
            return res.status(400).json({ error: 'Decrypt failed' });
        }
    }
    next();
});

async function verifySessionToken(token) {
    const payload = jwt.verify(token, JWT_SECRET);
    const sess = await getAsync(`SELECT * FROM sessions WHERE jti = ?`, [payload.jti]);
    if (!sess || sess.revoked === 1 || Date.now() > Number(sess.expires_at)) return null;
    const user = await getAsync(`SELECT * FROM users WHERE id = ?`, [sess.user_id]);
    if (!user || user.banned === 1) return null;
    const hb = await getAsync(`SELECT hwid FROM hwid_bans WHERE hwid = ?`, [user.hwid]);
    if (hb) return null;
    const appRow = await getAsync(`SELECT paused FROM apps WHERE id = ?`, [user.app_id]);
    if (!appRow || appRow.paused === 1) return null;
    return { payload, sess, user };
}

// ═══════════════ STATIC FILES (public فقط) ═══════════════
app.use(express.static(path.join(__dirname, 'public')));
app.get('/', (req, res) => {
    const pubIndex = path.join(__dirname, 'public', 'index.html');
    if (fs.existsSync(pubIndex)) return res.sendFile(pubIndex);
    res.sendFile(path.join(__dirname, 'login.html'));
});

// ═══════════════ LOGIN ═══════════════
app.post('/api/login', rateLimit, async (req, res) => {
    try {
        const { app_name, ownerid, secret, key, password, hwid, tools = [], version, exe_hash, nonce } = req.body || {};

        if (!(await checkNonce(nonce))) return res.status(403).json({ error: 'Access denied' });
        if (EXPECTED_EXE_HASH && exe_hash && String(exe_hash).toLowerCase() !== EXPECTED_EXE_HASH) {
            audit('exe_hash_mismatch', { ip: req.ip });
            return res.status(403).json({ error: 'Access denied' });
        }

        const hwidBan = await getAsync(`SELECT reason FROM hwid_bans WHERE hwid = ?`, [hwid]);
        if (hwidBan) return res.status(403).json({ error: 'Access denied' });

        if (!app_name || !ownerid || !secret || !key || !password || !hwid) {
            return res.status(400).json({ error: 'Missing fields' });
        }

        const appRow = await getAsync(`SELECT * FROM apps WHERE name = ? AND ownerid = ? AND secret = ?`, [app_name, ownerid, secret]);
        if (!appRow) return res.status(401).json({ error: 'Invalid credentials' });
        if (appRow.paused === 1) return res.status(403).json({ error: 'Access denied' });

        const user = await getAsync(`SELECT * FROM users WHERE app_id = ? AND username = ?`, [appRow.id, key]);
        if (!user) return res.status(401).json({ error: 'Invalid credentials' });

        let passOk = false;
        if (user.password && user.password.startsWith('$2')) {
            passOk = await bcrypt.compare(password, user.password);
        } else {
            passOk = user.password === password;
            if (passOk) {
                const hashed = await bcrypt.hash(password, 12);
                await runAsync(`UPDATE users SET password = ? WHERE id = ?`, [hashed, user.id]);
            }
        }
        if (!passOk) {
            audit('login_fail', { username: key, ip: req.ip });
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        if (user.banned === 1) return res.status(403).json({ error: 'Access denied' });
        if (user.expiry_date && new Date() > new Date(String(user.expiry_date).replace(' ', 'T'))) {
            return res.status(403).json({ error: 'Access denied' });
        }

        if (user.hwid === 'PENDING') {
            await runAsync(`UPDATE users SET hwid = ? WHERE id = ?`, [hwid, user.id]);
            await runAsync(`INSERT INTO hwid_history (user_id, hwid, ip) VALUES (?, ?, ?)`, [user.id, hwid, req.ip]);
        } else if (user.hwid && user.hwid !== 'NO_HWID' && user.hwid !== hwid) {
            await runAsync(`INSERT INTO hwid_history (user_id, hwid, ip) VALUES (?, ?, ?)`, [user.id, hwid, req.ip]);
            audit('hwid_mismatch', { username: user.username, ip: req.ip });
            return res.status(403).json({ error: 'Access denied' });
        }

        const toolsArr = Array.isArray(tools) ? tools : [];
        const isFlagged = toolsArr.length > 0;
        const toolsStr = toolsArr.join(',');
        await runAsync(
            `UPDATE users SET last_ip = ?, flagged = ?, detected_tools = ?, last_login = CURRENT_TIMESTAMP WHERE id = ?`,
            [req.ip, isFlagged ? 1 : 0, toolsStr, user.id]
        );

        if (isFlagged) {
            await runAsync(`INSERT OR REPLACE INTO hwid_bans (hwid, reason, banned_by) VALUES (?, ?, 'auto')`, [hwid, `Tools: ${toolsStr}`]);
            await runAsync(`UPDATE users SET banned = 1, ban_reason = ? WHERE id = ?`, [`Tools: ${toolsStr}`, user.id]);
            await runAsync(`UPDATE sessions SET revoked = 1 WHERE user_id = ?`, [user.id]);
            audit('auto_ban_tools', { username: user.username, ip: req.ip });
            sendDiscordAlert('⚠️ HWID BANNED: Tools Detected', `**User:** ${user.username}\n**IP:** ${req.ip}`, 0xFF0000);
            return res.status(403).json({ error: 'Access denied' });
        }

        const jti = crypto.randomUUID();
        const expiresAt = Date.now() + 2 * 60 * 60 * 1000;
        await runAsync(
            `INSERT INTO sessions (jti, user_id, app_id, hwid, expires_at, revoked) VALUES (?, ?, ?, ?, ?, 0)`,
            [jti, user.id, appRow.id, hwid, expiresAt]
        );

        const token = jwt.sign({ jti, uid: user.id, app_id: appRow.id, username: user.username }, JWT_SECRET, { expiresIn: '2h' });
        audit('login_ok', { username: user.username, tier: user.tier || 'lite', ip: req.ip });

        res.json({
            success: true,
            token,
            tier: user.tier || 'lite',
            expiry: user.expiry_date,
            update: { available: version && version !== appRow.latest_version, version: appRow.latest_version }
        });
    } catch (e) {
        log('LOGIN', e.message);
        res.status(500).json({ error: 'Server error' });
    }
});

// ═══════════════ VERIFY / HEARTBEAT / FEATURE / BUILDS ═══════════════
app.post('/api/verify', async (req, res) => {
    const { token } = req.body || {};
    if (!token) return res.status(400).json({ valid: false });
    try {
        const ctx = await verifySessionToken(token);
        if (!ctx) return res.status(403).json({ valid: false });
        res.json({ valid: true, username: ctx.user.username, tier: ctx.user.tier || 'lite', expiry: ctx.user.expiry_date });
    } catch {
        res.status(401).json({ valid: false });
    }
});

app.post('/api/heartbeat', async (req, res) => {
    const { token } = req.body || {};
    if (!token) return res.status(400).json({ alive: false });
    try {
        const ctx = await verifySessionToken(token);
        if (!ctx) return res.status(403).json({ alive: false });
        res.json({ alive: true, server_time: Date.now(), current_version: CURRENT_VERSION });
    } catch {
        res.status(401).json({ alive: false });
    }
});

app.post('/api/feature', async (req, res) => {
    const { token, feature, nonce } = req.body || {};
    if (!token || !feature) return res.status(400).json({ allowed: false });
    if (!(await checkNonce(nonce))) return res.status(403).json({ allowed: false });
    try {
        const ctx = await verifySessionToken(token);
        if (!ctx) return res.status(403).json({ allowed: false });
        const allowed = ctx.user.allowed_features || 'all';
        if (allowed !== 'all') {
            const list = allowed.split(',').map(s => s.trim());
            if (!list.includes(feature)) return res.json({ allowed: false });
        }
        db.run(`INSERT INTO feature_logs (user_id, feature) VALUES (?, ?)`, [ctx.user.id, feature]);
        res.json({ allowed: true });
    } catch {
        res.status(401).json({ allowed: false });
    }
});

app.post('/api/builds/request', async (req, res) => {
    const { token, build_id } = req.body || {};
    if (!token || !build_id) return res.status(400).json({ error: 'Missing fields' });
    try {
        const ctx = await verifySessionToken(token);
        if (!ctx) return res.status(403).json({ error: 'Access denied' });
        const tier = ctx.user.tier || 'lite';
        if (!(TIER_BUILDS[tier] || []).includes(build_id)) return res.status(403).json({ error: 'Access denied' });

        const fileMap = {
            lite: path.join(BUILDS_DIR, 'lite.bin'),
            pro: path.join(BUILDS_DIR, 'pro.bin'),
            full: path.join(BUILDS_DIR, 'full.bin'),
        };
        const target = fileMap[build_id];
        if (!target || !fs.existsSync(target)) return res.status(404).json({ error: 'Build not found' });

        audit('build_download', { username: ctx.user.username, build_id, ip: req.ip });
        res.setHeader('Content-Type', 'application/octet-stream');
        res.setHeader('Cache-Control', 'no-store');
        fs.createReadStream(target).pipe(res);
    } catch {
        res.status(401).json({ error: 'Access denied' });
    }
});

// ═══════════════ ADMIN ROUTES ═══════════════
app.post('/api/generate', authAdmin, async (req, res) => {
    const { app_id, username, password, expiry, hwid, allowed_features, tier = 'lite', key } = req.body || {};
    const newKey = key || generateKey();
    const hash = await bcrypt.hash(password || '123456', 12);
    const hwidStatus = hwid === '1' ? 'PENDING' : 'NO_HWID';
    const safeTier = TIER_BUILDS[tier] ? tier : 'lite';

    db.run(
        `INSERT INTO users (app_id, username, key, password, tier, expiry_date, hwid, allowed_features) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [app_id, username, newKey, hash, safeTier, expiry || null, hwidStatus, allowed_features || 'all'],
        function (err) {
            if (err) return res.status(500).json({ error: 'Database error' });
            if (key) db.run(`UPDATE keys SET used = 1, used_by = ? WHERE key = ?`, [username, key]);
            audit('admin_create_user', { username, tier: safeTier });
            res.json({ success: true, key: newKey });
        }
    );
});

app.get('/api/admin/users/:app_id', authAdmin, (req, res) => {
    db.all(
        `SELECT id, app_id, username, key, tier, hwid, expiry_date, allowed_features, detected_tools, last_ip, flagged, banned, ban_reason, last_login, created_at FROM users WHERE app_id = ? ORDER BY id DESC`,
        [req.params.app_id],
        (err, rows) => err ? res.status(500).json({ error: 'Database error' }) : res.json(rows)
    );
});

app.post('/api/admin/ban', authAdmin, async (req, res) => {
    const { id, reason = 'Banned by admin' } = req.body || {};
    await runAsync(`UPDATE users SET banned = 1, ban_reason = ? WHERE id = ?`, [reason, id]);
    await runAsync(`UPDATE sessions SET revoked = 1 WHERE user_id = ?`, [id]);
    audit('admin_ban', { id, reason });
    res.json({ success: true });
});

app.post('/api/admin/delete', authAdmin, (req, res) => {
    db.run(`UPDATE sessions SET revoked = 1 WHERE user_id = ?`, [req.body?.id]);
    db.run(`DELETE FROM users WHERE id = ?`, [req.body?.id], () => res.json({ success: true }));
});

app.post('/api/admin/reset_hwid', authAdmin, (req, res) => {
    db.run(`UPDATE users SET hwid = 'PENDING' WHERE id = ?`, [req.body?.id], () => res.json({ success: true }));
});

app.post('/api/admin/unban', authAdmin, (req, res) => {
    db.run(`UPDATE users SET banned = 0, flagged = 0, ban_reason = '', detected_tools = '' WHERE id = ?`, [req.body?.id], () => res.json({ success: true }));
});

app.post('/api/admin/set_features', authAdmin, (req, res) => {
    db.run(`UPDATE users SET allowed_features = ? WHERE id = ?`, [req.body?.allowed_features || 'all', req.body?.id], () => res.json({ success: true }));
});

app.post('/api/admin/generate_key', authAdmin, (req, res) => {
    const num = Math.min(Math.max(parseInt(req.body?.count) || 1, 1), 50);
    const keys = [];
    let remaining = num;
    const insertNext = () => {
        if (remaining === 0) return res.json({ success: true, keys });
        const newKey = generateLicenseKey();
        db.run(`INSERT OR IGNORE INTO keys (app_id, key, expiry_date) VALUES (?, ?, ?)`,
            [req.body.app_id, newKey, req.body.expiry || ''], function (err) {
                if (!err && this.changes > 0) { keys.push(newKey); remaining--; }
                insertNext();
            });
    };
    insertNext();
});

app.get('/api/admin/keys/:app_id', authAdmin, (req, res) => db.all(`SELECT * FROM keys WHERE app_id = ? ORDER BY id DESC`, [req.params.app_id], (e, r) => e ? res.status(500).json({ error: 'DB error' }) : res.json(r)));
app.post('/api/admin/delete_key', authAdmin, (req, res) => db.run(`DELETE FROM keys WHERE key = ?`, [req.body?.key], () => res.json({ success: true })));
app.post('/api/admin/set_key_expiry', authAdmin, (req, res) => db.run(`UPDATE keys SET expiry_date = ? WHERE key = ?`, [req.body?.expiry || '', req.body?.key], () => res.json({ success: true })));
app.get('/api/admin/hwid_bans', authAdmin, (req, res) => db.all(`SELECT * FROM hwid_bans ORDER BY id DESC`, [], (e, r) => e ? res.status(500).json({ error: 'DB error' }) : res.json(r)));
app.post('/api/admin/unban_hwid', authAdmin, (req, res) => db.run(`DELETE FROM hwid_bans WHERE hwid = ?`, [req.body?.hwid], () => res.json({ success: true })));
app.get('/api/admin/audit_logs', authAdmin, (req, res) => db.all(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200`, [], (e, r) => e ? res.status(500).json({ error: 'DB error' }) : res.json(r)));

app.get('/api/admin/apps', authAdmin, (req, res) => db.all(`SELECT * FROM apps ORDER BY id ASC`, [], (e, r) => e ? res.status(500).json({ error: 'DB error' }) : res.json(r)));
app.post('/api/admin/apps', authAdmin, (req, res) => {
    const { name } = req.body || {};
    if (!name) return res.status(400).json({ error: 'App name required' });
    const ownerid = crypto.randomBytes(8).toString('hex').toUpperCase();
    const secret = crypto.randomBytes(16).toString('hex');
    db.run(`INSERT INTO apps (name, ownerid, secret, version) VALUES (?, ?, ?, '1.0')`, [name, ownerid, secret], function (err) {
        if (err) return res.status(500).json({ error: 'Database error' });
        res.json({ success: true, id: this.lastID, ownerid, secret, version: '1.0' });
    });
});
app.post('/api/admin/apps/:id/pause', authAdmin, (req, res) => {
    const paused = req.body?.paused ? 1 : 0;
    db.run(`UPDATE apps SET paused = ? WHERE id = ?`, [paused, req.params.id], (err) => {
        if (err) return res.status(500).json({ error: 'DB error' });
        if (paused === 1) db.run(`UPDATE sessions SET revoked = 1 WHERE app_id = ?`, [req.params.id]);
        res.json({ success: true });
    });
});
app.delete('/api/admin/apps/:app_id', authAdmin, (req, res) => {
    db.run(`DELETE FROM sessions WHERE app_id = ?`, [req.params.app_id]);
    db.run(`DELETE FROM users WHERE app_id = ?`, [req.params.app_id], () => {
        db.run(`DELETE FROM apps WHERE id = ?`, [req.params.app_id], () => res.json({ success: true }));
    });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
    log('BOOT', `Server running on port ${PORT}`);
});