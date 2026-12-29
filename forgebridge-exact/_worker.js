// Forgebridge Technical Board — Pages Functions (advanced mode _worker.js)
// Free backend on Cloudflare Pages + D1 (binding: DB, database forgebridge-records).
// Static assets are served via env.ASSETS; only /api/* is handled here
// (see _routes.json). No payment is taken here: Paddle checkout stays in
// the frontend, and paid status is only set by a signature-verified
// Paddle webhook (env secret PADDLE_WEBHOOK_SECRET).

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });

const cleanId = (v) => String(v ?? "").trim().toUpperCase();
const cleanEmail = (v) => String(v ?? "").trim().toLowerCase();
const validEmail = (v) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v);

function publicRecord(row) {
  if (!row) return null;
  let categoryScores = null, topics = null;
  try { categoryScores = JSON.parse(row.category_scores || "null"); } catch {}
  try { topics = JSON.parse(row.topics || "null"); } catch {}
  return {
    certificateId: row.certificate_id,
    name: row.name,
    trade: row.trade,
    scorePercent: row.score_percent,
    correctCount: row.correct_count,
    totalCount: row.total_count,
    categoryScores,
    topics,
    passed: true,
    issuedAt: row.issued_at,
    paid: row.paid === 1,
    emailStatus: row.email_status || "not_sent",
    emailSendId: null,
  };
}

async function getRow(env, id) {
  return env.DB.prepare("SELECT * FROM records WHERE certificate_id = ?").bind(id).first();
}

async function saveRecord(request, env) {
  const body = await request.json().catch(() => null);
  const r = body?.record ?? body;
  if (!r) return json({ error: "Invalid record." }, 400);
  const id = cleanId(r.certificateId ?? r.id);
  const name = String(r.name ?? "").trim().slice(0, 120);
  const email = cleanEmail(r.email);
  if (!/^FTB-[A-Z0-9-]{4,20}$/.test(id) || name.length < 2 || !validEmail(email)) {
    return json({ error: "Please enter your full name and a valid email." }, 400);
  }
  const now = new Date().toISOString();
  // Client-supplied `paid` is never trusted; existing paid flag is preserved.
  await env.DB.prepare(
    `INSERT INTO records (certificate_id,name,email,phone,trade,score_percent,correct_count,total_count,category_scores,topics,issued_at,paid,email_status,created_at,updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,0,?,?,?)
     ON CONFLICT(certificate_id) DO UPDATE SET
       name=excluded.name, email=excluded.email, phone=excluded.phone, trade=excluded.trade,
       score_percent=excluded.score_percent, correct_count=excluded.correct_count,
       total_count=excluded.total_count, category_scores=excluded.category_scores,
       topics=excluded.topics, issued_at=excluded.issued_at, updated_at=excluded.updated_at`
  ).bind(
    id, name, email,
    r.phone ? String(r.phone).trim().slice(0, 40) : null,
    String(r.trade ?? "").slice(0, 80),
    Number(r.scorePercent ?? 0) || 0,
    Number(r.correctCount ?? 0) || 0,
    Number(r.totalCount ?? 20) || 20,
    JSON.stringify(r.categoryScores ?? null),
    JSON.stringify(r.topics ?? null),
    String(r.issuedAt ?? now),
    String(r.emailStatus ?? "not_sent").slice(0, 40),
    now, now
  ).run();
  const row = await getRow(env, id);
  return json({ ok: true, record: publicRecord(row) });
}

async function verify(url, env) {
  const id = cleanId(url.searchParams.get("id") ?? url.searchParams.get("certificateId"));
  if (!id) return json({ error: "Missing id." }, 400);
  const row = await getRow(env, id);
  // Public verify: never returns email or phone.
  return json({ record: publicRecord(row) }, row ? 200 : 404);
}

async function recover(request, env) {
  const body = await request.json().catch(() => ({}));
  const id = cleanId(body.id ?? body.certificateId);
  const email = cleanEmail(body.email);
  const row = id ? await getRow(env, id) : null;
  if (!row || row.email !== email) {
    return json({ record: null, email: null, phone: null }, 404);
  }
  return json({ record: publicRecord(row), email: row.email, phone: row.phone });
}

async function contact(request, env) {
  const body = await request.json().catch(() => ({}));
  const name = String(body.name ?? "").trim().slice(0, 120);
  const email = cleanEmail(body.email);
  const message = String(body.message ?? "").trim().slice(0, 4000);
  if (name.length < 2 || !validEmail(email) || message.length < 10) {
    return json({ error: "Please complete the contact form." }, 400);
  }
  const res = await env.DB.prepare(
    "INSERT INTO contact_messages (name,email,topic,message,certificate_id,created_at) VALUES (?,?,?,?,?,?)"
  ).bind(name, email, String(body.topic ?? "").slice(0, 120), message,
    body.certificateId ? cleanId(body.certificateId) : null, new Date().toISOString()).run();
  return json({ ok: true, reference: `MSG-${res.meta.last_row_id}` });
}

async function hmacHex(secret, data) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function paddleWebhook(request, env) {
  const raw = await request.text();
  let payload;
  try { payload = JSON.parse(raw); } catch { return json({ error: "Invalid JSON." }, 400); }
  const eventType = String(payload.event_type ?? payload.eventType ?? "");
  const data = payload.data ?? {};
  const custom = data.custom_data ?? data.customData ?? {};
  const certId = cleanId(custom.certificate_id ?? custom.certificateId);
  const txnId = String(data.id ?? "");
  const now = new Date().toISOString();

  const secret = env.PADDLE_WEBHOOK_SECRET;
  if (!secret) {
    // Honest state: without the secret we cannot verify Paddle sent this,
    // so the event is logged only and paid is NOT marked.
    await env.DB.prepare(
      "INSERT INTO webhook_events (event_type,certificate_id,transaction_id,verified,note,created_at) VALUES (?,?,?,0,?,?)"
    ).bind(eventType, certId || null, txnId || null,
      "PADDLE_WEBHOOK_SECRET not set; event logged, paid not marked", now).run();
    return json({ ok: true, verified: false, paidMarked: false,
      note: "PADDLE_WEBHOOK_SECRET is not set on the Pages project. Event logged only; paid status was NOT changed. Set the secret (Paddle dashboard > Notifications > webhook secret) as a Pages environment secret, then Paddle retries will verify and mark paid." }, 202);
  }

  // Paddle Billing signature: header "Paddle-Signature: ts=<unix>;h1=<hex hmac-sha256 of ts:rawBody>"
  const header = request.headers.get("paddle-signature") || "";
  const parts = Object.fromEntries(header.split(";").map((p) => {
    const i = p.indexOf("="); return [p.slice(0, i).trim(), p.slice(i + 1).trim()];
  }));
  const ts = parts.ts, h1 = (parts.h1 || "").toLowerCase();
  if (!ts || !h1 || Math.abs(Date.now() / 1000 - Number(ts)) > 300) {
    return json({ error: "Invalid or stale Paddle signature." }, 401);
  }
  const expected = await hmacHex(secret, `${ts}:${raw}`);
  let diff = expected.length ^ h1.length;
  for (let i = 0; i < Math.min(expected.length, h1.length); i++) {
    diff |= expected.charCodeAt(i) ^ h1.charCodeAt(i);
  }
  if (diff !== 0) return json({ error: "Invalid Paddle signature." }, 401);

  let paidMarked = false, recordFound = false;
  if (eventType === "transaction.completed" && certId) {
    const res = await env.DB.prepare(
      "UPDATE records SET paid=1, paddle_transaction_id=?, updated_at=? WHERE certificate_id=?"
    ).bind(txnId || null, now, certId).run();
    recordFound = res.meta.changes > 0;
    paidMarked = recordFound;
  }
  await env.DB.prepare(
    "INSERT INTO webhook_events (event_type,certificate_id,transaction_id,verified,note,created_at) VALUES (?,?,?,1,?,?)"
  ).bind(eventType, certId || null, txnId || null,
    paidMarked ? "paid marked" : (certId ? "record not found or non-completed event" : "no certificate_id in custom_data"), now).run();
  return json({ ok: true, verified: true, paidMarked, recordFound });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    try {
      if (path === "/api/health") return json({ ok: true, storage: "d1", time: new Date().toISOString() });
      if (path === "/api/records" && request.method === "POST") return await saveRecord(request, env);
      if (path === "/api/verify" && request.method === "GET") return await verify(url, env);
      if (path === "/api/recover" && request.method === "POST") return await recover(request, env);
      if (path === "/api/contact" && request.method === "POST") return await contact(request, env);
      if (path === "/api/paddle-webhook" && request.method === "POST") return await paddleWebhook(request, env);
      if (path.startsWith("/api/")) return json({ error: "Not found." }, 404);
    } catch (e) {
      return json({ error: "Server error." }, 500);
    }
    return env.ASSETS.fetch(request);
  },
};
