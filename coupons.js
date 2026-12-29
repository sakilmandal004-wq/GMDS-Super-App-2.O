'use strict';
// GMDS কুপন মডিউল: ছাড় শুধু ডেলিভারি চার্জে
const DAY = 86400000;
const DEFAULTS = {
    minOrder: 199, monthlyBudget: 5000, refNew: 25, refBy: 30, m5: 20, m8: 35,
    back15: 35, back30: 40, maxRefPerMonth: 5
};
const DONE = ['Delivered', 'Completed', 'Done'];
const ist = t => new Date(t + 330 * 60000).toISOString();
const month = t => ist(t).slice(0, 7);
const day = t => ist(t).slice(0, 10);

module.exports = ({ app, getDb, requireAuth, requireZoneAdmin, asyncHandler, bodyOf, httpError, cleanText, toNum, hit }) => {
    const ref = p => getDb('core').ref(p);
    const read = async p => (await ref(p).once('value')).val();
    const config = async () => ({ ...DEFAULTS, ...(await read('coupon_config')) });
    const statusOf = o => String(o.riderStatus || o.status || '');
    const cancelled = o => /^(Cancelled|Rejected)/i.test(statusOf(o));

    async function ordersOf(phone) {
        const get = async (db, path) => Object.entries((await getDb(db).ref(path)
            .orderByChild('phone').equalTo(phone).once('value')).val() || {})
            .map(([id, o]) => ({ ...o, id, ts: Number(o.createdAt) || 0 }));
        const lists = await Promise.all([get('core', 'all_orders'), get('shop', 'shop_orders')]);
        return lists.flat().sort((a, b) => a.ts - b.ts);
    }

    async function addSpent(amount, cap) {
        const r = await ref('coupon_budget/' + month(Date.now())).transaction(cur => {
            const next = (Number(cur) || 0) + amount;
            if (amount > 0 && next > cap) return;
            return Math.max(0, next);
        });
        return r.committed;
    }

    // ব্যবহৃত কুপন; বাতিল বা সেভ না হওয়া অর্ডারের কুপন ফেরত দেয়
    async function usedOf(phone, orders) {
        const used = (await read('coupon_used/' + phone)) || {};
        for (const [key, u] of Object.entries(used)) {
            const o = orders.find(x => x.id === String(u.orderId));
            if (o ? !cancelled(o) : Date.now() - u.at < 120000) continue;
            const r = await ref(`coupon_used/${phone}/${key}`).transaction(cur =>
                cur === null ? cur : (String(cur.orderId) === String(u.orderId) ? null : undefined));
            if (r.committed && month(u.at) === month(Date.now())) await addSpent(-u.discount, 0);
            delete used[key];
        }
        return used;
    }

    async function available(phone, device) {
        const now = Date.now();
        const [cfg, orders, refInfo, claims, invited] = await Promise.all([
            config(), ordersOf(phone), read('referrals/' + phone),
            read('coupon_claims/' + phone), read('referral_of/' + phone)
        ]);
        const used = await usedOf(phone, orders);
        const live = orders.filter(o => !cancelled(o));
        const good = live.filter(o => DONE.includes(statusOf(o)) && toNum(o.subtotal) >= cfg.minOrder);
        const trusted = orders.some(o => DONE.includes(statusOf(o)) && o.deviceHash === device);
        const list = [];
        const add = (key, title, percent, expires) => {
            if (!used[key] && percent > 0 && now < expires) list.push({ key, title, percent, expires });
        };

        if (refInfo && !live.length) add('ref_new', 'রেফার অফার (প্রথম অর্ডার)', cfg.refNew, refInfo.at + 15 * DAY);

        // অ্যাডমিন প্যানেলের কোড
        for (const code of Object.keys(claims || {})) {
            const c = await read('coupon_campaigns/' + code);
            if (c && c.active) add('code_' + code, code, c.percent, c.expires);
        }

        if (trusted) {
            // মাসের ৫ম ও ৮ম অর্ডার (দিনে একটি গোনা হয়)
            const months = {};
            good.forEach(o => {
                const days = months[month(o.ts)] || (months[month(o.ts)] = new Map());
                if (!days.has(day(o.ts))) days.set(day(o.ts), o.ts);
            });
            for (const [m, days] of Object.entries(months)) {
                const t = [...days.values()];
                if (t.length >= 4) add('m5_' + m, '৫ম অর্ডার অফার', cfg.m5, t[3] + 7 * DAY);
                if (t.length >= 7) add('m8_' + m, '৮ম অর্ডার অফার', cfg.m8, t[6] + 7 * DAY);
            }

            // অনেক দিন অর্ডার নেই
            const last = live.length ? live[live.length - 1].ts : 0;
            const recent = Object.entries(used).some(([k, u]) => k.startsWith('back') && now - u.at < 60 * DAY);
            if (good.length && !recent) {
                const gap = now - last;
                if (gap >= 30 * DAY) add('back30_' + last, 'ফিরে আসার অফার', cfg.back30, last + 37 * DAY);
                else if (gap >= 15 * DAY) add('back15_' + last, 'ফিরে আসার অফার', cfg.back15, last + 22 * DAY);
            }

            // যে রেফার করেছে: বন্ধুর অর্ডার ডেলিভারি হলে
            const perMonth = {};
            const rewards = [];
            for (const friend of Object.keys(invited || {})) {
                const first = (await ordersOf(friend))
                    .find(o => DONE.includes(statusOf(o)) && toNum(o.subtotal) >= cfg.minOrder);
                if (first) rewards.push({ friend, ts: first.ts });
            }
            rewards.sort((a, b) => a.ts - b.ts).forEach(r => {
                const m = month(r.ts);
                perMonth[m] = (perMonth[m] || 0) + 1;
                if (perMonth[m] <= cfg.maxRefPerMonth) add('refby_' + r.friend, 'রেফার পুরস্কার', cfg.refBy, r.ts + 15 * DAY);
            });
        }
        return { cfg, list };
    }

    // ---- সার্ভার ফাইল থেকে ডাকা হবে ----
    async function preview(phone, device, key, subtotal, fee) {
        const none = { discount: 0, fields: {} };
        if (!key) return none;
        const { cfg, list } = await available(phone, device);
        const c = list.find(x => x.key === String(key));
        if (!c) throw httpError(409, 'এই কুপনটি এখন ব্যবহার করা যাবে না।');
        if (subtotal < cfg.minOrder) throw httpError(409, `কুপনের জন্য কমপক্ষে ₹${cfg.minOrder} অর্ডার করুন।`);
        const discount = Math.min(fee, Math.round(fee * c.percent / 100));
        return { discount, cap: cfg.monthlyBudget, fields: { couponKey: c.key, couponDiscount: discount, deliveryFeeOriginal: fee } };
    }

    async function reserve(phone, c, orderId) {
        if (!c.fields.couponKey) return;
        const node = ref(`coupon_used/${phone}/${c.fields.couponKey}`);
        const r = await node.transaction(cur => cur === null
            ? { orderId: String(orderId), discount: c.discount, at: Date.now() } : undefined);
        if (!r.committed) throw httpError(409, 'এই কুপনটি আগেই ব্যবহার হয়েছে।');
        if (!(await addSpent(c.discount, c.cap))) {
            await node.remove();
            throw httpError(409, 'এই মাসের অফার শেষ হয়ে গেছে।');
        }
    }

    // ---- কাস্টমার API ----
    const route = (path, fn) => app.post(path, requireAuth, asyncHandler(async (req, res) => {
        if (!hit('coupon:' + req.userPhone, 20, 60000)) throw httpError(429, 'একটু পরে চেষ্টা করুন।');
        res.json({ status: 'success', ...(await fn(req, bodyOf(req))) });
    }));
    const codeOf = v => cleanText(v, 20).toUpperCase().replace(/[^A-Z0-9]/g, '');

    route('/api/coupons/mine', async req => ({ coupons: (await available(req.userPhone, req.tokenHash)).list }));

    route('/api/referral/my-code', async req => {
        const phone = req.userPhone;
        let code = await read(`users/${phone}/refCode`);
        while (!code) {
            const c = 'G' + require('crypto').randomBytes(4).toString('hex').toUpperCase();
            const r = await ref('referral_codes/' + c).transaction(cur => cur === null ? phone : undefined);
            if (r.committed) { code = c; await ref(`users/${phone}/refCode`).set(c); }
        }
        return { code };
    });

    route('/api/coupons/claim', async (req, b) => {
        const phone = req.userPhone, code = codeOf(b.code);
        if (!code) throw httpError(400, 'কোড লিখুন।');

        const inviter = await read('referral_codes/' + code);
        if (inviter) {
            if (inviter === phone) throw httpError(409, 'নিজের কোড ব্যবহার করা যাবে না।');
            if ((await ordersOf(phone)).length) throw httpError(409, 'রেফার কোড শুধু নতুন কাস্টমারের জন্য।');
            const r = await ref('referrals/' + phone).transaction(cur => cur === null
                ? { by: inviter, at: Date.now() } : undefined);
            if (!r.committed) throw httpError(409, 'আপনি আগেই রেফার কোড ব্যবহার করেছেন।');
            await ref(`referral_of/${inviter}/${phone}`).set(true);
            return { message: 'রেফার কোড যোগ হয়েছে।' };
        }

        const c = await read('coupon_campaigns/' + code);
        if (!c || !c.active || Date.now() > c.expires || (c.phone && c.phone !== phone)) {
            throw httpError(404, 'কোডটি সঠিক নয় বা মেয়াদ শেষ।');
        }
        const mine = ref(`coupon_claims/${phone}/${code}`);
        const first = await mine.transaction(cur => cur === null ? Date.now() : undefined);
        if (!first.committed) throw httpError(409, 'আপনি কোডটি আগেই নিয়েছেন।');
        const count = await ref(`coupon_campaigns/${code}/claimed`).transaction(cur =>
            (Number(cur) || 0) < c.maxClaims ? (Number(cur) || 0) + 1 : undefined);
        if (!count.committed) { await mine.remove(); throw httpError(409, 'এই কোডের সব কুপন শেষ।'); }
        return { message: 'কুপন যোগ হয়েছে।' };
    });

    // ---- অ্যাডমিন প্যানেল API (হেডার x-admin-key) ----
    const admin = (path, fn) => app.post(path, requireZoneAdmin, asyncHandler(async (req, res) =>
        res.json({ status: 'success', ...(await fn(bodyOf(req))) })));
    const range = (v, lo, hi, label) => {
        const n = toNum(v);
        if (!(n >= lo && n <= hi)) throw httpError(400, `${label}: ${lo} থেকে ${hi}`);
        return n;
    };

    admin('/api/coupon-admin/save-code', async b => {
        const code = codeOf(b.code);
        if (code.length < 4) throw httpError(400, 'কোড কমপক্ষে ৪ অক্ষর।');
        const phone = cleanText(b.phone, 10);
        if (phone && !/^[0-9]{10}$/.test(phone)) throw httpError(400, 'ফোন নম্বর ঠিক নেই।');
        await ref('coupon_campaigns/' + code).update({
            percent: range(b.percent, 1, 100, 'ছাড় %'),
            maxClaims: phone ? 1 : range(b.maxClaims, 1, 100000, 'ক্লেম সীমা'),
            expires: Date.now() + range(b.days, 1, 365, 'মেয়াদ (দিন)') * DAY,
            phone: phone || null, active: b.active !== false
        });
        return { code };
    });

    admin('/api/coupon-admin/config', async b => {
        const patch = {};
        Object.keys(DEFAULTS).forEach(k => { if (b[k] !== undefined) patch[k] = range(b[k], 0, 1000000, k); });
        if (Object.keys(patch).length) await ref('coupon_config').update(patch);
        return { config: await config() };
    });

    admin('/api/coupon-admin/list', async () => ({
        codes: (await read('coupon_campaigns')) || {},
        spentThisMonth: (await read('coupon_budget/' + month(Date.now()))) || 0
    }));

    return { preview, reserve };
};
