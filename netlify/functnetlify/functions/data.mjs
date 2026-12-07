import { getStore } from "@netlify/blobs";

const H = {
  "content-type": "application/json",
  "access-control-allow-origin": "*",
  "access-control-allow-headers": "content-type,x-admin-hash,x-deleg-id,x-deleg-hash",
  "access-control-allow-methods": "GET,PUT,POST,OPTIONS",
  "cache-control": "no-store",
};
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: H });
const HEX = /^[0-9a-f]{64}$/;
const PK = ["roster", "ckD", "ckA", "ckT"];
const IDR = /^[\w-]{1,60}$/;
const BAD = new Set(["__proto__", "constructor", "prototype"]);
const same = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };
const okAtt = (v) => v === null || (v && typeof v === "object" && typeof v.s === "string" && v.s.length <= 3 && (v.note === undefined || (typeof v.note === "string" && v.note.length <= 300)));
const okPhoto = (v) => v === null || (typeof v === "string" && v.length <= 90000 && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(v));
const okRoster = (v) => Array.isArray(v) && v.length === 5 && v.every((d) => Array.isArray(d) && d.length === 3 && d.every((c) => Array.isArray(c) && c.length <= 60 && c.every((x) => typeof x === "string" && x.length <= 40)));

// ตรวจผู้ช่วย: รหัสต้องตรง, สมาชิกต้องยังอยู่, ล็อกชั่วคราวเมื่อผิดหลายครั้ง
async function dAuth(store, cur, id, hash) {
  if (!IDR.test(id) || !HEX.test(hash)) return { ok: false, status: 401 };
  const dg = (await store.get("deleg", { type: "json" })) || {};
  const rec = dg[id];
  if (!rec) return { ok: false, status: 401 };
  const fk = "dfail/" + id;
  const f = (await store.get(fk, { type: "json" })) || { n: 0, until: 0 };
  if (f.until > Date.now()) return { ok: false, status: 429, locked: Math.ceil((f.until - Date.now()) / 1000) };
  const m = cur && cur.data && Array.isArray(cur.data.members) ? cur.data.members.find((x) => x.id === id) : null;
  if (!m || !same(rec.hash, hash)) {
    const n = f.n + 1;
    await store.setJSON(fk, { n, until: n >= 5 ? Date.now() + Math.min(900, 60 * (n - 4)) * 1000 : 0 });
    return { ok: false, status: 401 };
  }
  if (f.n) await store.setJSON(fk, { n: 0, until: 0 });
  return { ok: true, perms: rec.perms || {}, name: m.name };
}

// ใช้การแก้ไขของผู้ช่วยกับข้อมูลล่าสุด เฉพาะส่วนที่ได้รับสิทธิ์ (ผิดสิทธิ์ = ปฏิเสธทั้งชุด)
function applyOps(data, ops, p, self) {
  const cnt = {};
  data.dAtt = data.dAtt || {}; data.tAtt = data.tAtt || {}; data.subs = data.subs || {}; data.rosters = data.rosters || {};
  for (const o of ops) {
    if (!o || typeof o !== "object" || typeof o.k !== "string" || BAD.has(o.k)) return null;
    const v = o.v === undefined ? null : o.v;
    let box, name;
    if (o.t === "dAtt") {
      if (!(p.ckD || (p.roster && v === null)) || !okAtt(v)) return null;
      box = data.dAtt; name = "เช็คเวร";
    } else if (o.t === "tAtt") {
      if (!p.ckT || !okAtt(v)) return null;
      box = data.tAtt; name = "เช็คฝึก";
    } else if (o.t === "att") {
      const c = o.c === "acts" ? "ckA" : o.c === "train" ? "ckT" : null;
      if (!c || !p[c] || !okAtt(v) || typeof o.id !== "string") return null;
      const it = (data[o.c] || []).find((x) => x.id === o.id);
      if (!it) continue;
      it.att = it.att || {}; box = it.att; name = c === "ckA" ? "เช็คกิจกรรม" : "เช็คฝึก";
    } else if (o.t === "photo") {
      if (o.k !== self || !okPhoto(v)) return null;
      const m = (data.members || []).find((x) => x.id === self);
      if (!m) return null;
      if (v === null) delete m.photo; else m.photo = v;
      cnt["รูปโปรไฟล์"] = (cnt["รูปโปรไฟล์"] || 0) + 1;
      continue;
    } else if (o.t === "sub") {
      if (!p.roster || !(v === null || (typeof v === "string" && v.length <= 40))) return null;
      box = data.subs; name = "จัดเวร/แทนเวร";
    } else if (o.t === "roster") {
      if (!p.roster || !/^\d{4}-\d{2}$/.test(o.k) || !okRoster(v)) return null;
      box = data.rosters; name = "จัดเวร/แทนเวร";
    } else return null;
    if (v === null) delete box[o.k]; else box[o.k] = v;
    cnt[name] = (cnt[name] || 0) + 1;
  }
  return cnt;
}

export default async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: H });
  const store = getStore({ name: "duty", consistency: "strong" });
  const url = new URL(req.url);
  const auth = await store.get("auth", { type: "json" });
  const cur = await store.get("state", { type: "json" });

  if (req.method === "POST" && url.searchParams.get("dlogin")) {
    let b = {};
    try { b = await req.json(); } catch {}
    const a = await dAuth(store, cur, String(b.id || ""), String(b.hash || ""));
    return a.ok ? J({ ok: true, perms: a.perms }) : J({ ok: false, locked: a.locked || 0 }, a.status);
  }

  if (req.method === "POST" && url.searchParams.get("claim")) {
    let b = {};
    try { b = await req.json(); } catch {}
    const id = String(b.id || ""), hash = String(b.hash || "");
    const ok = IDR.test(id) && HEX.test(hash) && cur && cur.data && Array.isArray(cur.data.members) && cur.data.members.some((x) => x.id === id);
    if (!ok) return J({ ok: false }, 400);
    const dg = (await store.get("deleg", { type: "json" })) || {};
    if (dg[id]) return J({ ok: false, exists: true }, 409);
    dg[id] = { perms: {}, hash };
    await store.setJSON("deleg", dg);
    return J({ ok: true, perms: {} });
  }

  if (req.method === "POST") {
    let b = {};
    try { b = await req.json(); } catch {}
    if (!auth) return J({ needsInit: true });
    return J({ ok: typeof b.hash === "string" && b.hash === auth.hash });
  }

  if (req.method === "GET") {
    const hasAuth = !!auth;
    if (!cur) return J({ empty: true, hasAuth });
    if (url.searchParams.get("rev") === String(cur.rev)) return J({ same: true, rev: cur.rev, hasAuth });
    const data = { ...cur.data };
    delete data.adminHash;
    const dg = (await store.get("deleg", { type: "json" })) || {};
    data.perms = Object.fromEntries(Object.entries(dg).filter(([, v]) => Object.keys(v.perms || {}).length).map(([k, v]) => [k, v.perms]));
    data.claimed = Object.keys(dg);
    return J({ rev: cur.rev, data, hasAuth });
  }

  if (req.method === "PUT") {
    const h = req.headers.get("x-admin-hash") || "";
    let b;
    try { b = await req.json(); } catch { return J({ error: "bad json" }, 400); }
    const did = req.headers.get("x-deleg-id");
    if (did) {
      const a = await dAuth(store, cur, did, req.headers.get("x-deleg-hash") || "");
      if (!a.ok) return J({ error: "unauthorized", locked: a.locked || 0 }, a.status);
      if (!cur) return J({ error: "no state" }, 409);
      if (!Array.isArray(b.ops) || b.ops.length > 800) return J({ error: "bad ops" }, 400);
      const nd = structuredClone(cur.data);
      const cnt = applyOps(nd, b.ops, a.perms, did);
      if (!cnt) return J({ error: "forbidden" }, 403);
      const sum = Object.entries(cnt).map(([k, n]) => k + " " + n).join(", ");
      if (!sum) return J({ rev: cur.rev, same: true });
      const day = new Date().toISOString().slice(0, 10);
      if (!(await store.get("backup/" + day))) await store.setJSON("backup/" + day, cur);
      nd.log = Array.isArray(nd.log) ? nd.log : [];
      nd.log.push({ t: Date.now(), x: "[" + (Object.keys(a.perms).length ? "ผู้ช่วย " : "สมาชิก ") + a.name + "] " + sum });
      if (nd.log.length > 500) nd.log.splice(0, nd.log.length - 500);
      delete nd.adminHash; delete nd.perms; delete nd.claimed;
      nd.savedAt = Date.now();
      const rev = cur.rev + 1;
      await store.setJSON("state", { rev, data: nd, at: Date.now() });
      return J({ rev });
    }
    if (!HEX.test(h)) return J({ error: "unauthorized" }, 401);
    if (!auth) {
      if (b.initHash !== h) return J({ error: "unauthorized" }, 401);
      await store.setJSON("auth", { hash: h });
    } else if (auth.hash !== h) {
      return J({ error: "unauthorized" }, 401);
    }
    const d = b.data;
    if (!d || !Array.isArray(d.members) || !Array.isArray(d.acts)) return J({ error: "bad data" }, 400);
    if (cur && !b.force && b.rev !== cur.rev) return J({ error: "conflict", rev: cur.rev }, 409);
    // สำรองข้อมูลก่อนเขียนทับ วันละ 1 ชุด
    if (cur) {
      const day = new Date().toISOString().slice(0, 10);
      const bk = "backup/" + day;
      if (!(await store.get(bk))) await store.setJSON(bk, cur);
    }
    delete d.adminHash;
    delete d.perms; delete d.claimed;
    if (b.deleg && typeof b.deleg === "object") {
      const dg = (await store.get("deleg", { type: "json" })) || {};
      for (const [id, e] of Object.entries(b.deleg)) {
        if (!IDR.test(id) || !e || typeof e !== "object") continue;
        if (e.reset) { delete dg[id]; continue; }
        const p = {};
        if (!e.remove) for (const k of PK) if (e.perms && e.perms[k] === true) p[k] = true;
        if (!Object.keys(p).length) { if (dg[id]) dg[id].perms = {}; continue; }
        const hash = HEX.test(e.hash || "") ? e.hash : dg[id] && dg[id].hash;
        if (!hash) return J({ error: "need code" }, 400);
        dg[id] = { perms: p, hash };
      }
      await store.setJSON("deleg", dg);
    }
    const rev = (cur ? cur.rev : 0) + 1;
    await store.setJSON("state", { rev, data: d, at: Date.now() });
    if (typeof b.newHash === "string" && HEX.test(b.newHash)) await store.setJSON("auth", { hash: b.newHash });
    return J({ rev });
  }
  return J({ error: "method" }, 405);
};
