// Netlify Function: บัญชีการเงิน (รายรับ/รายจ่าย เงินสด/บัญชี) — แยกจากผู้ดูแลหลัก
// วางที่ netlify/functions/finance.mjs  (ต้องมี @netlify/blobs ในโปรเจกต์ เหมือนฟังก์ชัน data เดิม)
import { getStore } from "@netlify/blobs";
import { timingSafeEqual } from "node:crypto";

const KEY = "doc", RL = "ratelimit";
const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-headers": "content-type,x-fin-hash,x-admin-hash",
  "access-control-allow-methods": "GET,POST,OPTIONS",
};
const J = (o, s = 200) =>
  new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store", ...CORS } });

const HEX = /^[a-f0-9]{64}$/;
const eq = (a, b) => {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a), Buffer.from(b));
};
const r2 = (n) => Math.round(n * 100) / 100;
const emptyDoc = () => ({ rev: 0, hash: "", opening: { cash: 0, bank: 0 }, entries: [], log: [] });

// ข้อมูลที่ส่งออกให้ทุกคนดู (ไม่มี hash)
const pub = (d) => ({ rev: d.rev, opening: d.opening, entries: d.entries, log: d.log.slice(-60), hasAuth: !!d.hash });

// ตรวจรหัสผู้ดูแลหลักผ่านฟังก์ชัน data เดิม (ใช้โปรโตคอล login เดียวกับหน้าเว็บ)
async function adminOk(req, h) {
  if (!HEX.test(h || "")) return false;
  try {
    const r = await fetch(new URL(req.url).origin + "/.netlify/functions/data?login=1", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ hash: h }),
    });
    const j = await r.json();
    return j && j.ok === true;
  } catch { return false; }
}

// จำกัดการเดารหัส: ผิด 5 ครั้งล็อก IP นั้น 60 วินาที
async function locked(store, ip) {
  const m = (await store.get(RL, { type: "json" }).catch(() => null)) || {};
  const x = m[ip];
  return !!(x && x.until && x.until > Date.now());
}
async function fail(store, ip) {
  const m = (await store.get(RL, { type: "json" }).catch(() => null)) || {};
  const now = Date.now();
  for (const k of Object.keys(m)) if ((m[k].until || 0) < now && now - (m[k].t || 0) > 3600e3) delete m[k];
  const x = m[ip] && now - m[ip].t < 600e3 ? m[ip] : { n: 0 };
  x.n++; x.t = now; if (x.n >= 5) { x.until = now + 60e3; x.n = 0; }
  m[ip] = x;
  await store.setJSON(RL, m);
}
async function ok(store, ip) {
  const m = (await store.get(RL, { type: "json" }).catch(() => null)) || {};
  if (m[ip]) { delete m[ip]; await store.setJSON(RL, m); }
}

function cleanEntry(e) {
  if (!e || typeof e !== "object") return null;
  const amt = r2(Number(e.amt));
  if (!["in", "out", "xfer"].includes(e.type) || !["cash", "bank"].includes(e.acct)) return null;
  if (!isFinite(amt) || amt <= 0 || amt > 1e9) return null;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(e.d)) || isNaN(Date.parse(e.d))) return null;
  return { type: e.type, acct: e.acct, amt, d: e.d, cat: String(e.cat || "").slice(0, 30), note: String(e.note || "").slice(0, 200) };
}
const T = { in: "รายรับ", out: "รายจ่าย", xfer: "โอนย้าย" }, A = { cash: "เงินสด", bank: "บัญชี" };
const fm = (n) => n.toLocaleString("th-TH", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const lg = (d, x) => { d.log.push({ x, t: Date.now() }); if (d.log.length > 200) d.log.splice(0, d.log.length - 200); };
const desc = (e) => `${T[e.type]} ${fm(e.amt)} บาท${e.type === "xfer" ? "" : " (" + A[e.acct] + ")"}${e.cat ? " · " + e.cat : ""}`;

export default async (req, context) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  const store = getStore("finance");
  const ip = (context && context.ip) || req.headers.get("x-nf-client-connection-ip") || "unknown";
  const url = new URL(req.url);
  const doc = (await store.get(KEY, { type: "json" }).catch(() => null)) || emptyDoc();

  if (req.method === "GET") return J(pub(doc));
  if (req.method !== "POST") return J({ error: "method" }, 405);

  let b; try { b = await req.json(); } catch { return J({ error: "bad json" }, 400); }

  // เข้าสู่ระบบเหรัญญิก
  if (url.searchParams.get("login")) {
    if (!doc.hash) return J({ noauth: true });
    if (await locked(store, ip)) return J({ error: "locked" }, 429);
    if (eq(b && b.hash, doc.hash)) { await ok(store, ip); return J({ ok: true }); }
    await fail(store, ip); return J({ ok: false });
  }

  const fh = req.headers.get("x-fin-hash") || "", ah = req.headers.get("x-admin-hash") || "";
  if (await locked(store, ip)) return J({ error: "locked" }, 429);
  const isTre = !!doc.hash && eq(fh, doc.hash);

  // ตั้ง/เปลี่ยนรหัส: ผู้ดูแลหลัก (ตั้ง/รีเซ็ต) หรือเหรัญญิกเอง (เปลี่ยน)
  if (b.op === "setpw") {
    if (!HEX.test(b.newHash || "")) return J({ error: "bad hash" }, 400);
    const viaAdmin = !isTre && ah && (await adminOk(req, ah));
    if (!isTre && !viaAdmin) { await fail(store, ip); return J({ error: "unauthorized" }, 401); }
    doc.hash = b.newHash; doc.rev++;
    lg(doc, viaAdmin ? "ผู้ดูแลหลักตั้ง/รีเซ็ตรหัสเหรัญญิก" : "เหรัญญิกเปลี่ยนรหัส");
    await store.setJSON(KEY, doc); return J({ ok: true, doc: pub(doc) });
  }

  // แก้รายการการเงิน: เหรัญญิกเท่านั้น (ผู้ดูแลหลักแก้ไม่ได้)
  if (!isTre) { if (fh) await fail(store, ip); return J({ error: "unauthorized" }, 401); }

  if (b.op === "opening") {
    const c = r2(Number(b.cash)), k = r2(Number(b.bank));
    if (!isFinite(c) || !isFinite(k) || Math.abs(c) > 1e9 || Math.abs(k) > 1e9) return J({ error: "bad" }, 400);
    doc.opening = { cash: c, bank: k }; lg(doc, `ตั้งยอดยกมา เงินสด ${fm(c)} · บัญชี ${fm(k)}`);
  } else if (b.op === "add") {
    const e = cleanEntry(b.entry); if (!e) return J({ error: "bad entry" }, 400);
    if (doc.entries.length >= 20000) return J({ error: "full" }, 400);
    doc.entries.push({ id: "f" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), ...e, t: Date.now() });
    lg(doc, "เพิ่ม" + desc(e));
  } else if (b.op === "edit") {
    const i = doc.entries.findIndex((x) => x.id === b.id), e = cleanEntry(b.entry);
    if (i < 0 || !e) return J({ error: "bad" }, 400);
    doc.entries[i] = { ...doc.entries[i], ...e }; lg(doc, "แก้ไข" + desc(e));
  } else if (b.op === "del") {
    const i = doc.entries.findIndex((x) => x.id === b.id); if (i < 0) return J({ error: "bad" }, 400);
    lg(doc, "ลบ" + desc(doc.entries[i])); doc.entries.splice(i, 1);
  } else return J({ error: "op" }, 400);

  doc.rev++; await store.setJSON(KEY, doc);
  return J({ ok: true, doc: pub(doc) });
};
