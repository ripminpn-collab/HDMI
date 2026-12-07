import { getStore } from "@netlify/blobs";

const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json" } });
const TYPES = ["bug", "idea", "issue"], STATUS = ["new", "doing", "done"];

/* ตรวจรหัสผู้ดูแลผ่านฟังก์ชัน data เดิม (login=1 ตอบ {ok:true} เมื่อรหัสถูก) */
async function isAdmin(req) {
  const h = req.headers.get("x-admin-hash");
  if (!h) return false;
  const base = process.env.URL || new URL(req.url).origin;
  try {
    const r = await fetch(base + "/.netlify/functions/data?login=1", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ hash: h })
    });
    return !!(await r.json()).ok;
  } catch { return false; }
}

async function sha(s) {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

export default async (req, context) => {
  const store = getStore("feedback");

  /* ทุกคนส่งได้ (จำกัดความถี่ต่อ IP: ห่างกัน 15 วินาที และไม่เกิน 15 ครั้ง/วัน) */
  if (req.method === "POST") {
    let b; try { b = await req.json(); } catch { return J({ error: "bad" }, 400); }
    if (b.website) return J({ ok: true });                       // honeypot กันบอท
    const text = String(b.text || "").trim().slice(0, 1500);
    if (text.length < 3 || !TYPES.includes(b.type)) return J({ error: "bad" }, 400);

    const rs = getStore("feedback-rate"), k = await sha(context?.ip || req.headers.get("x-nf-client-connection-ip") || "x");
    const now = Date.now(), day = new Date(now).toISOString().slice(0, 10);
    let rec = (await rs.get(k, { type: "json" })) || { day, n: 0, last: 0 };
    if (rec.day !== day) rec = { day, n: 0, last: 0 };
    if (now - rec.last < 15000 || rec.n >= 15) return J({ error: "rate" }, 429);
    rec.n++; rec.last = now; await rs.setJSON(k, rec);

    const id = String(now).padStart(13, "0") + "-" + Math.random().toString(36).slice(2, 7);
    await store.setJSON(id, {
      id, t: now, type: b.type, text,
      name: String(b.name || "").trim().slice(0, 60),
      memberId: b.memberId ? String(b.memberId).slice(0, 40) : null,
      ua: String(b.ua || "").slice(0, 200), status: "new"
    });
    return J({ ok: true });
  }

  /* ที่เหลือเฉพาะผู้ดูแล */
  if (!(await isAdmin(req))) return J({ error: "unauthorized" }, 401);

  if (req.method === "GET") {
    const { blobs } = await store.list();
    const keys = blobs.map(x => x.key).sort().reverse().slice(0, 200);
    const items = (await Promise.all(keys.map(k => store.get(k, { type: "json" })))).filter(Boolean);
    return J({ items });
  }
  const b = await req.json().catch(() => ({}));
  if (!/^[0-9a-z-]+$/.test(b.id || "")) return J({ error: "bad id" }, 400);
  if (req.method === "PATCH") {
    const rec = await store.get(b.id, { type: "json" });
    if (!rec || !STATUS.includes(b.status)) return J({ error: "bad" }, 400);
    rec.status = b.status; await store.setJSON(b.id, rec);
    return J({ ok: true });
  }
  if (req.method === "DELETE") { await store.delete(b.id); return J({ ok: true }); }
  return J({ error: "method" }, 405);
};
