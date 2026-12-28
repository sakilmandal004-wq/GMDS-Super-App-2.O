'use strict';
/*
 * GMDS hardening layer
 * server.js-এ express.json(...) লাইনের ঠিক নিচে:
 *     require('./hardening')(app, { redis });
 */
const crypto = require('crypto');

const sha256 = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const VOLATILE = new Set(['orderId', 'time', 'timestamp']);
const PENDING_TTL = 120;          // সেকেন্ড
const KEYED_TTL = 24 * 3600;      // অ্যাপ Idempotency-Key পাঠালে
const AUTO_TTL = 90;              // না পাঠালে: হুবহু একই অর্ডার ৯০ সেকেন্ড আটকাবে

function stable(v, top) {
    if (Array.isArray(v)) return '[' + v.map(x => stable(x)).join(',') + ']';
    if (v && typeof v === 'object') {
        return '{' + Object.keys(v).filter(k => !(top && VOLATILE.has(k))).sort()
            .map(k => JSON.stringify(k) + ':' + stable(v[k])).join(',') + '}';
    }
    return JSON.stringify(v) || 'null';
}

module.exports = function harden(app, { redis } = {}) {
    // ---------- ১. পরিবেশ যাচাই ----------
    const problems = [];
    if (process.env.REQUIRE_FIREBASE_OTP !== 'true') problems.push('REQUIRE_FIREBASE_OTP is not "true"');
    if (!String(process.env.ALLOWED_ORIGINS || '').trim()) problems.push('ALLOWED_ORIGINS is empty');
    if (String(process.env.ADMIN_KEY || '').length < 16) problems.push('ADMIN_KEY is shorter than 16');
    if (!redis) problems.push('Redis is not configured (idempotency is per-server only)');
    problems.forEach(p => console.warn('SECURITY: ' + p));
    if (process.env.STRICT_ENV === 'true' && problems.length) {
        console.error('STRICT_ENV=true: refusing to start.');
        process.exit(1);
    }

    // ---------- ২. Request ID, JSON লগ, P95 ----------
    const stats = new Map();
    app.use((req, res, next) => {
        const start = process.hrtime.bigint();
        const path = req.path.slice(0, 80);
        req.id = crypto.randomUUID();
        res.setHeader('X-Request-Id', req.id);
        res.on('finish', () => {
            const ms = Number(process.hrtime.bigint() - start) / 1e6;
            const route = res.statusCode === 404 ? 'not-found' : req.method + ' ' + path;
            let s = stats.get(route);
            if (!s && stats.size < 100) stats.set(route, s = { count: 0, errors: 0, times: [] });
            if (s) {
                s.count++;
                if (res.statusCode >= 500) s.errors++;
                s.times.push(ms);
                if (s.times.length > 500) s.times.shift();
            }
            console.log(JSON.stringify({ t: new Date().toISOString(), id: req.id, route, status: res.statusCode, ms: Math.round(ms) }));
        });
        next();
    });

    // ---------- ৩. মেট্রিক্স (শুধু অ্যাডমিন) ----------
    let fails = 0, failReset = Date.now();
    app.get('/api/ops/metrics', (req, res) => {
        if (Date.now() - failReset > 15 * 60 * 1000) { fails = 0; failReset = Date.now(); }
        const key = String(process.env.ADMIN_KEY || '');
        const given = String(req.headers['x-admin-key'] || '');
        const ok = key.length >= 16 && crypto.timingSafeEqual(Buffer.from(sha256(key)), Buffer.from(sha256(given)));
        if (fails >= 20) return res.status(429).json({ status: 'error', message: 'Try again later.' });
        if (!ok) { fails++; return res.status(401).json({ status: 'error', message: 'Invalid admin key.' }); }
        const routes = {};
        for (const [route, s] of stats) {
            const sorted = [...s.times].sort((a, b) => a - b);
            routes[route] = { count: s.count, errors: s.errors, p95ms: Math.round(sorted[Math.ceil(sorted.length * 0.95) - 1] || 0) };
        }
        res.json({ status: 'success', uptimeSec: Math.round(process.uptime()), routes });
    });

    // ---------- ৪. Idempotency ----------
    const memory = new Map();
    const memGet = k => {
        const e = memory.get(k);
        if (e && e.exp > Date.now()) return e.val;
        memory.delete(k);
        return null;
    };
    const memSet = (k, val, ttl) => {
        if (memory.size > 10000) memory.delete(memory.keys().next().value);
        memory.set(k, { val, exp: Date.now() + ttl * 1000 });
    };
    async function claim(k, val) {
        if (memGet(k)) return false;
        memSet(k, val, PENDING_TTL);              // একই সার্ভারে সাথে সাথে লক
        if (!redis) return true;
        try { return !!(await redis.set(k, val, { nx: true, ex: PENDING_TTL })); }
        catch (e) { console.error('Idempotency Redis:', e.message); return true; }
    }
    async function read(k) {
        if (redis) {
            try { const v = await redis.get(k); if (v) return v; }
            catch (e) { console.error('Idempotency Redis:', e.message); }
        }
        return memGet(k);
    }
    async function save(k, val, ttl) {
        memSet(k, val, ttl);
        if (redis) await redis.set(k, val, { ex: ttl });
    }
    async function release(k) {
        memory.delete(k);
        if (redis) await redis.del(k);
    }

    app.use('/api/place-order', async (req, res, next) => {
        try {
            const token = String(req.headers['x-device-token'] || req.headers.authorization || '').replace(/^Bearer /, '').trim();
            if (req.method !== 'POST' || !/^[a-f0-9]{64}$/.test(token)) return next();

            const header = String(req.headers['idempotency-key'] || '');
            if (header && !/^[A-Za-z0-9_-]{8,80}$/.test(header)) {
                return res.status(400).json({ status: 'error', message: 'Invalid Idempotency-Key.' });
            }
            const hash = sha256(stable(req.body || {}, true));
            const key = 'idem:' + sha256(token + ':' + (header || 'auto:' + hash));

            if (!(await claim(key, { hash, state: 'pending' }))) {
                const old = await read(key);
                if (old && old.hash !== hash) return res.status(422).json({ status: 'error', message: 'This request key was already used for a different order.' });
                if (old && old.state === 'done') return res.status(old.code).json(old.body);
                return res.status(409).json({ status: 'error', message: 'আপনার অর্ডার প্রসেস হচ্ছে। একটু পরে My Orders দেখুন।' });
            }

            const send = res.json.bind(res);
            res.json = body => {
                const ok = res.statusCode < 300 && body && body.status === 'success';
                const job = ok
                    ? save(key, { hash, state: 'done', code: res.statusCode, body }, header ? KEYED_TTL : AUTO_TTL)
                    : release(key);
                job.catch(e => console.error('Idempotency save:', e.message));
                return send(body);
            };
            next();
        } catch (e) { next(e); }
    });
};
