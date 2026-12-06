import { getStore } from "@netlify/blobs";

const H = {
  "content-type": "application/json",
  "access-control-allow-origin": "*",
  "access-control-allow-headers": "content-type,x-admin-hash",
  "access-control-allow-methods": "GET,PUT,POST,OPTIONS",
  "cache-control": "no-store",
};
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: H });
const HEX = /^[0-9a-f]{64}$/;

export default async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: H });
  const store = getStore({ name: "duty", consistency: "strong" });
  const url = new URL(req.url);
  const auth = await store.get("auth", { type: "json" });
  const cur = await store.get("state", { type: "json" });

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
    return J({ rev: cur.rev, data, hasAuth });
  }

  if (req.method === "PUT") {
    const h = req.headers.get("x-admin-hash") || "";
    let b;
    try { b = await req.json(); } catch { return J({ error: "bad json" }, 400); }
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
    const rev = (cur ? cur.rev : 0) + 1;
    await store.setJSON("state", { rev, data: d, at: Date.now() });
    if (typeof b.newHash === "string" && HEX.test(b.newHash)) await store.setJSON("auth", { hash: b.newHash });
    return J({ rev });
  }
  return J({ error: "method" }, 405);
};
