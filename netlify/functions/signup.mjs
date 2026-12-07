import { getStore } from "@netlify/blobs";

const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json" } });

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
async function all(store) {
  const { blobs } = await store.list();
  return (await Promise.all(blobs.map(b => store.get(b.key, { type: "json" })))).filter(Boolean);
}

export default async (req, context) => {
  const store = getStore("signups");

  /* รายชื่อสมาชิกที่สมัครเอง (ชื่อ/ชั้นปี) ให้เว็บรวมเข้ากับรายชื่อหลัก */
  if (req.method === "GET") {
    const items = (await all(store)).sort((a, b) => a.at - b.at)
      .map(({ id, name, year, at }) => ({ id, name, year, at }));
    return J({ items });
  }

  /* ทุกคนสมัครได้ (จำกัด: ห่างกัน 10 วินาที, ไม่เกิน 5 ครั้ง/วัน/IP, รวมไม่เกิน 500 คน) */
  if (req.method === "POST") {
    let b; try { b = await req.json(); } catch { return J({ error: "bad" }, 400); }
    if (b.website) return J({ ok: true, id: "m0" });                    // honeypot
    const name = String(b.name || "").trim().replace(/\s+/g, " ");
    const year = Number(b.year);
    if (name.length < 2 || name.length > 30 || /[<>]/.test(name) || ![1, 2, 3].includes(year))
      return J({ error: "bad" }, 400);

    const rs = getStore("signup-rate"), k = await sha(context?.ip || req.headers.get("x-nf-client-connection-ip") || "x");
    const now = Date.now(), day = new Date(now).toISOString().slice(0, 10);
    let rec = (await rs.get(k, { type: "json" })) || { day, n: 0, last: 0 };
    if (rec.day !== day) rec = { day, n: 0, last: 0 };
    if (now - rec.last < 10000 || rec.n >= 5) return J({ error: "rate" }, 429);

    const cur = await all(store);
    if (cur.length >= 500) return J({ error: "full" }, 429);
    if (cur.some(a => a.name.toLowerCase() === name.toLowerCase())) return J({ error: "dup" }, 409);

    rec.n++; rec.last = now; await rs.setJSON(k, rec);
    const id = "m" + now + "_" + Math.random().toString(36).slice(2, 6);
    await store.setJSON(id, { id, name, year, at: now });
    return J({ ok: true, id });
  }

  /* ลบบัญชี: เฉพาะผู้ดูแล (เว็บเรียกเองตอนผู้ดูแลลบสมาชิกถาวร) */
  if (req.method === "DELETE") {
    if (!(await isAdmin(req))) return J({ error: "unauthorized" }, 401);
    const b = await req.json().catch(() => ({}));
    if (!/^m[0-9a-z_]+$/.test(b.id || "")) return J({ error: "bad id" }, 400);
    await store.delete(b.id);
    return J({ ok: true });
  }
  return J({ error: "method" }, 405);
};
