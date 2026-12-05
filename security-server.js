'use strict';

/* =========================================================================
   GMDS MASTER SECURITY GATEWAY v5.0.0
   মূল ব্যাকএন্ড কোনো সংবেদনশীল কাজ করার আগে এই গেটওয়েকে জিজ্ঞেস করে (precheck)।
   গেটওয়ে যাচাই করে "allow" বা "deny" দেয়; জবাবটিও HMAC দিয়ে সাইন করা।

   Render Environment Variables:
     MASTER_SECURITY_KEY        (কমপক্ষে ৩২ অক্ষর; মূল ব্যাকএন্ডেও হুবহু একই)
     MASTER_SECURITY_KEY_PREV   (ঐচ্ছিক; কী বদলানোর সময় পুরোনোটা)
     FIREBASE_SA_CORE           (Service Account)
     ALLOWED_ORIGINS            (ঐচ্ছিক; ব্রাউজার ব্যবহার না হলে খালি রাখুন)
     TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID  (ঐচ্ছিক; অ্যালার্ট)
     RISK_DENY_SCORE            (ডিফল্ট 70)

   Firebase Rules (gmds-super-app):
     "security_request_nonces": { ".indexOn": ["expiresAt"], ".read": false, ".write": false }
     "security_audit_events":   { ".indexOn": ["ts"],        ".read": false, ".write": false }
     "security_blocklist":      { ".indexOn": ["expiresAt"], ".read": false, ".write": false }
   ========================================================================= */

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const admin = require('firebase-admin');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const VERSION = '5.1.0';
// মূল ব্যাকএন্ডের অভ্যন্তরীণ (private) ঠিকানা; অ্যাপ এখন এই গেটওয়ের লিংকে কথা বলবে
const MAIN_BACKEND_URL = (process.env.MAIN_BACKEND_URL || '').replace(/\/$/, '');
const MAIN_TIMEOUT_MS = Number(process.env.MAIN_TIMEOUT_MS) || 15000;
const PORT = Number(process.env.PORT) || 5003;
const KEY_CURRENT = process.env.MASTER_SECURITY_KEY || '';
const KEY_PREV = process.env.MASTER_SECURITY_KEY_PREV || '';
const FIREBASE_SA_CORE = process.env.FIREBASE_SA_CORE || '';
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
const TG_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '';
const TG_CHAT = process.env.TELEGRAM_CHAT_ID || '';
const DENY_SCORE = Number(process.env.RISK_DENY_SCORE) || 70;
const DATABASE_URL = 'https://gmds-super-app-default-rtdb.asia-southeast1.firebasedatabase.app';

const W10 = 10 * 60 * 1000, W30 = 30 * 60 * 1000, W60 = 60 * 60 * 1000;

if (KEY_CURRENT.length < 32) { console.error('FATAL: MASTER_SECURITY_KEY must be at least 32 characters.'); process.exit(1); }
if (KEY_PREV && KEY_PREV.length < 32) { console.error('FATAL: MASTER_SECURITY_KEY_PREV must be at least 32 characters.'); process.exit(1); }
if (!FIREBASE_SA_CORE) { console.error('FATAL: FIREBASE_SA_CORE is required.'); process.exit(1); }

// ------------------------------------------------------------------
// FIREBASE ADMIN
// ------------------------------------------------------------------
let db, firebaseApp;
try {
    const sa = FIREBASE_SA_CORE.trim().startsWith('{')
        ? JSON.parse(FIREBASE_SA_CORE)
        : JSON.parse(Buffer.from(FIREBASE_SA_CORE, 'base64').toString('utf8'));
    firebaseApp = admin.initializeApp({ credential: admin.credential.cert(sa), databaseURL: DATABASE_URL }, 'gmdsMasterSecurity');
    db = firebaseApp.database();
} catch (e) {
    console.error('FATAL: Firebase initialization failed:', e.message);
    process.exit(1);
}

// ------------------------------------------------------------------
// HELPERS
// ------------------------------------------------------------------
const asyncH = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const hmacHex = (key, data) => crypto.createHmac('sha256', key).update(data).digest('hex');
const hashId = v => hmacHex(KEY_CURRENT, 'id:' + String(v)).slice(0, 32);   // IP/ফোন কখনো কাঁচা অবস্থায় লগে যায় না

function safeEqualHex(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const x = Buffer.from(a, 'utf8'), y = Buffer.from(b, 'utf8');
    return x.length === y.length && crypto.timingSafeEqual(x, y);
}

// ---- in-memory counters ----
const counters = new Map();
function bump(key, windowMs) {
    const now = Date.now();
    const arr = (counters.get(key) || []).filter(t => now - t < windowMs);
    arr.push(now); counters.set(key, arr);
    return arr.length;
}
function count(key, windowMs) {
    const now = Date.now();
    return (counters.get(key) || []).filter(t => now - t < windowMs).length;
}
const distinctMap = new Map();
function distinctAdd(key, val, windowMs) {
    const now = Date.now();
    const m = distinctMap.get(key) || new Map();
    for (const [k, t] of m) if (now - t >= windowMs) m.delete(k);
    m.set(val, now); distinctMap.set(key, m);
    return m.size;
}
setInterval(() => {
    const now = Date.now();
    for (const [k, arr] of counters) {
        const f = arr.filter(t => now - t < W60);
        if (f.length) counters.set(k, f); else counters.delete(k);
    }
    for (const [k, m] of distinctMap) {
        for (const [v, t] of m) if (now - t >= W60) m.delete(v);
        if (!m.size) distinctMap.delete(k);
    }
    for (const [ip, until] of ipBan) if (until <= now) ipBan.delete(ip);
    if (counters.size > 200000) counters.clear();
}, 5 * 60 * 1000).unref();

// ---- audit log (থ্রটলড: একই ধরনের ঘটনা প্রতি মিনিটে একবার) ----
const lastLog = new Map();
async function logSecurityEvent(type, details = {}, critical = false) {
    const k = type + ':' + (details.ipId || '-');
    const now = Date.now();
    if (!critical && now - (lastLog.get(k) || 0) < 60000) return;
    lastLog.set(k, now);
    if (lastLog.size > 20000) lastLog.clear();
    try {
        await db.ref('security_audit_events').push({ type, ts: now, at: new Date(now).toISOString(), ...details });
    } catch (e) { console.error('Audit log failed:', e.message); }
}

const lastAlert = new Map();
async function alertAdmin(text) {
    if (!TG_TOKEN || !TG_CHAT) return;
    const now = Date.now();
    if (now - (lastAlert.get(text) || 0) < 5 * 60 * 1000) return;
    lastAlert.set(text, now);
    try {
        await fetch(`https://api.telegram.org/bot${TG_TOKEN}/sendMessage`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chat_id: TG_CHAT, text: '🛡️ GMDS Security: ' + text })
        });
    } catch (e) { console.error('Alert failed:', e.message); }
}

// ---- blocklist (Firebase লিসেনার → RAM, তাই চেক হয় তাৎক্ষণিক) ----
const blocklist = new Map();   // "ip_<id>" | "phone_<id>" -> expiresAt (0 = স্থায়ী)
db.ref('security_blocklist').on('value', snap => {
    blocklist.clear();
    snap.forEach(c => { blocklist.set(c.key, Number((c.val() || {}).expiresAt) || 0); });
}, err => console.error('blocklist listener:', err.message));

function isBlocked(kind, value) {
    const e = blocklist.get(kind + '_' + hashId(value));
    return e !== undefined && (e === 0 || e > Date.now());
}
async function addBlock(kind, value, minutes, reason) {
    const key = kind + '_' + hashId(value);
    const expiresAt = minutes > 0 ? Date.now() + minutes * 60000 : 0;
    blocklist.set(key, expiresAt);
    try { await db.ref('security_blocklist/' + key).set({ expiresAt, reason: String(reason).slice(0, 100), at: Date.now() }); }
    catch (e) { console.error('Block write failed:', e.message); }
}
async function removeBlock(kind, value) {
    const key = kind + '_' + hashId(value);
    blocklist.delete(key);
    try { await db.ref('security_blocklist/' + key).remove(); } catch (e) { console.error('Unblock failed:', e.message); }
}

// ---- পুরোনো ডাটা মোছা (nonce / audit / মেয়াদোত্তীর্ণ ব্লক) ----
async function purge(path, field, cutoff, from) {
    try {
        let q = db.ref(path).orderByChild(field);
        if (from !== undefined) q = q.startAt(from);
        const snap = await q.endAt(cutoff).limitToFirst(500).once('value');
        const up = {};
        snap.forEach(c => { up[c.key] = null; });
        if (Object.keys(up).length) await db.ref(path).update(up);
    } catch (e) { console.error('Purge failed for', path, e.message); }
}
setInterval(() => {
    purge('security_request_nonces', 'expiresAt', Date.now());
    purge('security_audit_events', 'ts', Date.now() - 30 * 24 * 3600 * 1000);
    purge('security_blocklist', 'expiresAt', Date.now(), 1);
}, 10 * 60 * 1000).unref();

// ------------------------------------------------------------------
// MIDDLEWARE
// ------------------------------------------------------------------
app.use(helmet({
    contentSecurityPolicy: { directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"], baseUri: ["'none'"], formAction: ["'none'"] } },
    crossOriginEmbedderPolicy: false,
    hsts: { maxAge: 31536000, includeSubDomains: true }
}));
app.use((req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });

app.use('/api/security', cors({
    origin(origin, cb) {
        if (!origin || ALLOWED_ORIGINS.includes(origin)) return cb(null, true);   // সার্ভার-টু-সার্ভারে Origin থাকে না
        return cb(new Error('Origin not allowed.'));
    },
    methods: ['GET', 'POST'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Security-Signature', 'X-Timestamp', 'X-Request-Nonce'],
    maxAge: 600
}));

app.use('/api/security', express.json({
    limit: '20kb', strict: true,
    verify(req, res, buf) { req.rawBody = Buffer.from(buf); }
}));

const publicLimiter = rateLimit({
    windowMs: 10 * 60 * 1000, limit: 60,
    standardHeaders: 'draft-8', legacyHeaders: false,
    message: { status: 'error', message: 'Too many requests.' }
});

// ------------------------------------------------------------------
// সাইন করা রিকোয়েস্ট যাচাই: method + path + timestamp + nonce + body
// ------------------------------------------------------------------
const ipBan = new Map();   // ip -> ban শেষের সময় (ভুল সিগনেচারের স্প্যামারদের জন্য)

async function authFail(req, res, type, status, message) {
    const ip = req.ip || 'unknown';
    const n = bump('authfail:' + ip, W10);
    logSecurityEvent(type, { ipId: hashId(ip), path: req.path });
    if (n >= 10) {
        ipBan.set(ip, Date.now() + W30);
        logSecurityEvent('ip_auto_banned', { ipId: hashId(ip) }, true);
        alertAdmin('একটি IP বারবার ভুল সিগনেচার পাঠিয়েছে; ৩০ মিনিটের জন্য ব্লক করা হলো।');
    }
    return res.status(status).json({ status: 'error', message });
}

async function verifySigned(req, res, next) {
    const ip = req.ip || 'unknown';
    const ban = ipBan.get(ip);
    if (ban && ban > Date.now()) return res.status(403).json({ status: 'error', message: 'Blocked.' });

    const signature = (req.get('x-security-signature') || '').toLowerCase();
    const timestamp = req.get('x-timestamp') || '';
    const nonce = req.get('x-request-nonce') || '';

    if (!/^\d{13}$/.test(timestamp) || !/^[A-Za-z0-9_-]{16,128}$/.test(nonce) || !/^[a-f0-9]{64}$/.test(signature)) {
        return authFail(req, res, 'invalid_signature_headers', 401, 'Invalid security headers.');
    }
    const requestTime = Number(timestamp);
    if (Math.abs(Date.now() - requestTime) > 5 * 60 * 1000) {
        return authFail(req, res, 'expired_signed_request', 401, 'Request timestamp expired.');
    }

    const path = req.originalUrl.split('?')[0];
    const signed = Buffer.concat([
        Buffer.from(`${req.method}.${path}.${timestamp}.${nonce}.`, 'utf8'),
        req.rawBody || Buffer.alloc(0)
    ]);
    let matchedKey = null;
    for (const k of [KEY_CURRENT, KEY_PREV].filter(Boolean)) {
        if (safeEqualHex(signature, hmacHex(k, signed))) { matchedKey = k; break; }
    }
    if (!matchedKey) return authFail(req, res, 'invalid_hmac_signature', 401, 'Signature verification failed.');

    // সিগনেচার ঠিক হলে তবেই Firebase-এ nonce লেখা (অচেনা কেউ ডাটাবেস খরচ বাড়াতে পারে না)
    const nonceRef = db.ref('security_request_nonces/' + crypto.createHash('sha256').update(nonce).digest('hex'));
    try {
        const r = await nonceRef.transaction(cur => {
            if (cur && cur.expiresAt > Date.now()) return;
            return { createdAt: Date.now(), expiresAt: requestTime + 5 * 60 * 1000 };
        });
        if (!r.committed) {
            logSecurityEvent('replayed_signed_request', { ipId: hashId(ip) }, true);
            return res.status(409).json({ status: 'error', message: 'Duplicate request rejected.' });
        }
    } catch (e) {
        console.error('Nonce verification unavailable:', e.message);
        return res.status(503).json({ status: 'error', message: 'Security verification temporarily unavailable.' });
    }
    req.sigKey = matchedKey;
    req.reqNonce = nonce;
    next();
}

// জবাবও সাইন করা: মূল ব্যাকএন্ড নিশ্চিত হয় জবাবটা সত্যিই গেটওয়ে থেকে এসেছে
function sendSigned(req, res, status, obj) {
    const body = JSON.stringify(obj);
    const ts = String(Date.now());
    res.set('X-Gateway-Timestamp', ts);
    res.set('X-Gateway-Signature', hmacHex(req.sigKey, `${req.reqNonce}.${ts}.${body}`));
    res.status(status).type('application/json').send(body);
}

// ------------------------------------------------------------------
// RISK ENGINE
// (CGNAT-এর কারণে একই IP-তে অনেক আসল ইউজার থাকে, তাই IP সীমা উদার, ফোন সীমা কঠোর)
// ------------------------------------------------------------------
const ACTIONS = new Set(['login', 'place_order', 'cancel_order', 'account_delete', 'admin']);
const PHONE_LIMIT = { login: 6, place_order: 6, cancel_order: 8, account_delete: 2 };

function evaluate({ action, phone, ip }) {
    const reasons = [];
    let score = 0;
    const add = (n, r) => { score += n; reasons.push(r); };

    if (ip && isBlocked('ip', ip)) return { decision: 'deny', score: 100, reasons: ['ip_blocked'] };
    if (phone && isBlocked('phone', phone)) return { decision: 'deny', score: 100, reasons: ['phone_blocked'] };

    const ipId = ip ? hashId(ip) : null;
    const phId = phone ? hashId(phone) : null;

    if (phId) {
        if (bump(`v:${action}:${phId}`, W10) > (PHONE_LIMIT[action] || 20)) add(60, 'phone_velocity');
        if (ipId && distinctAdd('ips:' + phId, ipId, W30) > 4) add(25, 'phone_many_ips');
        const tamper = count('tamper:' + phId, W60);
        if (tamper) add(Math.min(60, tamper * 20), 'tamper_history');
        if (count('fail:' + phId, W30) >= 5) add(40, 'repeated_failures');
    }
    if (ipId) {
        if (bump(`v:${action}:ip:${ipId}`, W10) > (action === 'admin' ? 20 : 60)) add(50, 'ip_velocity');
        if (phId) {
            const d = distinctAdd('phones:' + ipId, phId, W30);
            if (d > 30) add(70, 'ip_account_farming');
            else if (d > 15) add(40, 'ip_many_phones');
        }
        if (count('authfail:' + (ip || ''), W10) >= 5) add(30, 'ip_auth_failures');
    }
    return { decision: score >= DENY_SCORE ? 'deny' : 'allow', score, reasons };
}

// ------------------------------------------------------------------
// ROUTES
// ------------------------------------------------------------------
app.get('/healthz', (req, res) => res.json({ ok: true }));

// মূল ব্যাকএন্ড কাজ করার আগে এখানে জিজ্ঞেস করে
app.post('/api/security/precheck', verifySigned, asyncH(async (req, res) => {
    const b = req.body && typeof req.body === 'object' ? req.body : {};
    const action = b.action;
    const phone = b.phone === undefined ? null : b.phone;
    const ip = b.ip === undefined ? null : b.ip;
    const subject = b.subject === undefined ? null : b.subject;   // ডিভাইস টোকেনের হ্যাশ (লগইনের পর)

    if (typeof action !== 'string' || !ACTIONS.has(action) ||
        (phone !== null && !/^[0-9]{10}$/.test(String(phone))) ||
        (subject !== null && !/^[a-f0-9]{64}$/.test(String(subject))) ||
        (ip !== null && !/^[0-9a-fA-F:.]{3,64}$/.test(String(ip))) ||
        (phone === null && subject === null && ip === null)) {
        return sendSigned(req, res, 400, { status: 'error', message: 'Invalid precheck request.' });
    }

    const who = phone ? String(phone) : (subject ? String(subject) : null);
    const v = evaluate({ action, phone: who, ip: ip && String(ip) });

    if (v.decision === 'deny') {
        const ipId = ip ? hashId(ip) : null, phId = who ? hashId(who) : null;
        logSecurityEvent('precheck_denied', { action, score: v.score, reasons: v.reasons, ipId, phId });
        if (phId && bump('deny:' + phId, W30) >= 5) {
            await addBlock('phone', who, 60, 'auto: repeated denies');
            alertAdmin(`একটি ফোন নম্বর বারবার ব্যর্থ হওয়ায় ৬০ মিনিটের জন্য ব্লক (${v.reasons.join(',')})।`);
        }
        if (action === 'admin' && ipId && bump('denyip:' + ipId, W30) >= 5) {
            await addBlock('ip', String(ip), 30, 'auto: admin abuse');
            alertAdmin('অ্যাডমিন এন্ডপয়েন্টে সন্দেহজনক IP ৩০ মিনিটের জন্য ব্লক।');
        }
    }
    sendSigned(req, res, 200, { status: 'success', decision: v.decision, score: v.score, reasons: v.reasons });
}));

// মূল ব্যাকএন্ড ফলাফল জানায়, যাতে রিস্ক ইঞ্জিন শেখে
app.post('/api/security/report', verifySigned, asyncH(async (req, res) => {
    const b = req.body && typeof req.body === 'object' ? req.body : {};
    const type = b.type;
    const phone = b.phone === undefined ? null : b.phone;
    const subject = b.subject === undefined ? null : b.subject;
    const ip = b.ip === undefined ? null : b.ip;
    if (!['auth_failed', 'tamper'].includes(type) ||
        (phone !== null && !/^[0-9]{10}$/.test(String(phone))) ||
        (subject !== null && !/^[a-f0-9]{64}$/.test(String(subject))) ||
        (ip !== null && !/^[0-9a-fA-F:.]{3,64}$/.test(String(ip)))) {
        return sendSigned(req, res, 400, { status: 'error', message: 'Invalid report.' });
    }
    const who = phone ? String(phone) : (subject ? String(subject) : null);
    if (who) bump((type === 'auth_failed' ? 'fail:' : 'tamper:') + hashId(who), W60);
    if (type === 'auth_failed' && ip) bump('authfail:' + String(ip), W10);
    logSecurityEvent('backend_report_' + type, { phId: who ? hashId(who) : null });
    sendSigned(req, res, 202, { status: 'success', accepted: true });
}));

// ব্লকলিস্ট ম্যানেজ (শুধু সাইন করা কলে)
app.post('/api/security/blocklist', verifySigned, asyncH(async (req, res) => {
    const b = req.body && typeof req.body === 'object' ? req.body : {};
    const okKind = b.kind === 'ip' || b.kind === 'phone';
    const val = String(b.value || '');
    const okVal = b.kind === 'ip' ? /^[0-9a-fA-F:.]{3,64}$/.test(val) : /^[0-9]{10}$/.test(val);
    const minutes = Number(b.minutes === undefined ? 0 : b.minutes);
    if (!['add', 'remove'].includes(b.op) || !okKind || !okVal || !(minutes >= 0 && minutes <= 43200)) {
        return sendSigned(req, res, 400, { status: 'error', message: 'Invalid blocklist request.' });
    }
    if (b.op === 'add') await addBlock(b.kind, val, minutes, String(b.reason || 'manual'));
    else await removeBlock(b.kind, val);
    logSecurityEvent('blocklist_' + b.op, { kind: b.kind }, true);
    sendSigned(req, res, 200, { status: 'success' });
}));

// Firebase ID token যাচাই (ঠিক করা: নামকরা অ্যাপের auth ব্যবহার)
app.post('/api/security/verify-firebase-token', publicLimiter, asyncH(async (req, res) => {
    const m = (req.get('authorization') || '').match(/^Bearer (.+)$/);
    if (!m) return res.status(401).json({ status: 'error', message: 'Firebase ID token required.' });
    try {
        const d = await firebaseApp.auth().verifyIdToken(m[1], true);
        res.json({ status: 'success', verified: true, uid: d.uid, authTime: d.auth_time });
    } catch (e) {
        logSecurityEvent('firebase_token_rejected', { ipId: hashId(req.ip || 'unknown') });
        res.status(401).json({ status: 'error', message: 'Invalid, expired, or revoked authentication token.' });
    }
}));

// ------------------------------------------------------------------
// ERRORS + START
// ------------------------------------------------------------------
// ------------------------------------------------------------------
// REVERSE PROXY মোড: অ্যাপ → এই গেটওয়ে (যাচাই) → মূল ব্যাকএন্ড (কোড অপরিবর্তিত)
// ------------------------------------------------------------------
app.use('/api/security', (req, res) => res.status(404).json({ status: 'error', message: 'Endpoint not found.' }));

const GATE_ROUTES = [
    ['/api/login', 'login'], ['/api/place-order', 'place_order'],
    ['/api/order/cancel', 'cancel_order'], ['/api/account/delete', 'account_delete'],
    ['/api/zone-admin/', 'admin'], ['/api/offer-admin/', 'admin']
];
function actionFor(req) {
    if (req.method !== 'POST') return null;
    for (const [prefix, action] of GATE_ROUTES) {
        if (req.path === prefix || (prefix.endsWith('/') && req.path.startsWith(prefix))) return action;
    }
    return null;
}
// লগইনের পর ইউজারের পরিচয় = device token (বডি পড়ার দরকার নেই)
function identityOf(req) {
    const t = String(req.get('x-device-token') || (req.get('authorization') || '').replace(/^Bearer /, '') || '').trim();
    return /^[a-f0-9]{64}$/.test(t) ? t : null;
}

const denyBody = { status: 'error', message: 'নিরাপত্তা যাচাইয়ে আটকে গেছে। কিছুক্ষণ পরে আবার চেষ্টা করুন।' };

const gateMiddleware = asyncH(async (req, res, next) => {
    if (req.method === 'OPTIONS') return next();                 // CORS preflight মূল সার্ভারই সামলায়
    const ip = req.ip || 'unknown';
    if (isBlocked('ip', ip)) return res.status(403).json(denyBody);

    const action = actionFor(req);
    if (!action) return next();

    const who = identityOf(req);
    const v = evaluate({ action, phone: who, ip });
    if (v.decision === 'allow') return next();

    const ipId = hashId(ip);
    logSecurityEvent('proxy_denied', { action, score: v.score, reasons: v.reasons, ipId });
    if (who && bump('deny:' + hashId(who), W30) >= 5) {
        await addBlock('phone', who, 60, 'auto: repeated denies');
        alertAdmin(`একটি অ্যাকাউন্ট বারবার ব্যর্থ হওয়ায় ৬০ মিনিটের জন্য ব্লক (${v.reasons.join(',')})।`);
    }
    if (action === 'admin' && bump('denyip:' + ipId, W30) >= 5) {
        await addBlock('ip', ip, 30, 'auto: admin abuse');
        alertAdmin('অ্যাডমিন এন্ডপয়েন্টে সন্দেহজনক IP ৩০ মিনিটের জন্য ব্লক।');
    }
    return res.status(403).json(denyBody);
});

if (MAIN_BACKEND_URL) {
    const { createProxyMiddleware } = require('http-proxy-middleware');
    app.use(gateMiddleware, createProxyMiddleware({
        target: MAIN_BACKEND_URL,
        changeOrigin: true,
        xfwd: false,                                             // নিচে নিজেই আসল IP বসাই
        proxyTimeout: MAIN_TIMEOUT_MS,
        timeout: MAIN_TIMEOUT_MS,
        on: {
            proxyReq(proxyReq, req) {
                proxyReq.setHeader('x-forwarded-for', req.ip || '');   // মূল সার্ভার (trust proxy 1) এটাই আসল IP ধরবে
                proxyReq.setHeader('x-forwarded-proto', 'https');
            },
            proxyRes(proxyRes, req) {
                if (proxyRes.statusCode === 401) bump('authfail:' + (req.ip || 'unknown'), W10);
            },
            error(err, req, res) {
                console.error('Main backend unreachable:', err.message);
                if (res && !res.headersSent && typeof res.writeHead === 'function') {
                    res.writeHead(502, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ status: 'error', message: 'সার্ভার এখন ব্যস্ত। একটু পরে আবার চেষ্টা করুন।' }));
                }
            }
        }
    }));
    console.log('Reverse proxy ON → main backend');
} else {
    console.warn('⚠️ MAIN_BACKEND_URL not set - proxy mode is OFF.');
}

app.use((req, res) => res.status(404).json({ status: 'error', message: 'Endpoint not found.' }));
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
    if (res.headersSent) return next(err);
    if (err && err.type === 'entity.parse.failed') return res.status(400).json({ status: 'error', message: 'Invalid JSON request.' });
    if (err && err.type === 'entity.too.large') return res.status(413).json({ status: 'error', message: 'Request too large.' });
    if (err && err.message === 'Origin not allowed.') return res.status(403).json({ status: 'error', message: 'Origin not allowed.' });
    console.error('Gateway error:', err && err.message);
    res.status(500).json({ status: 'error', message: 'Internal security error.' });
});

const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`GMDS Master Security Gateway v${VERSION} listening on port ${PORT}`);
});
server.headersTimeout = 20 * 1000;
server.requestTimeout = 30 * 1000;
server.keepAliveTimeout = 65 * 1000;

process.on('unhandledRejection', err => console.error('Unhandled rejection:', (err && err.message) || err));
process.on('uncaughtException', err => {
    console.error('Uncaught exception:', (err && err.message) || err);
    server.close(() => process.exit(1));
});
process.on('SIGTERM', () => server.close(() => process.exit(0)));
