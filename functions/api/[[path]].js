// Cloudflare Pages Function — /api/*
// Bindings: D1 database "DB" · Secret "ACCESS_CODE"
const enc = new TextEncoder();
const J = (o, s = 200, h = {}) =>
  new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...h } });

async function sign(env, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode('pq:' + env.ACCESS_CODE), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const s = await crypto.subtle.sign('HMAC', k, enc.encode(msg));
  return [...new Uint8Array(s)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function authed(req, env) {
  const m = /(?:^|;\s*)sid=(\d+)\.([a-f0-9]+)/.exec(req.headers.get('cookie') || '');
  return !!m && +m[1] > Date.now() && (await sign(env, m[1])) === m[2];
}
const same = (a, b) => {
  if (a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
};

export async function onRequest({ request: req, env, params }) {
  const [a, id] = params.path || [];
  const m = req.method;
  if (!env.ACCESS_CODE || !env.DB) return J({ error: 'not_configured' }, 500);

  if (a === 'login' && m === 'POST') {
    await new Promise(r => setTimeout(r, 400));
    const { code = '' } = await req.json().catch(() => ({}));
    if (!same(String(code), env.ACCESS_CODE)) return J({ error: 'bad_code' }, 401);
    const exp = String(Date.now() + 30 * 864e5);
    return J({ ok: 1 }, 200, { 'set-cookie': `sid=${exp}.${await sign(env, exp)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=2592000` });
  }
  if (a === 'logout') return J({ ok: 1 }, 200, { 'set-cookie': 'sid=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0' });
  if (!(await authed(req, env))) return J({ error: 'auth' }, 401);
  if (a !== 'orders') return J({ error: 'not_found' }, 404);

  if (m === 'GET') {
    const since = +new URL(req.url).searchParams.get('since') || 0;
    const { results } = await env.DB.prepare('SELECT data, server_ts FROM orders WHERE server_ts > ? ORDER BY server_ts').bind(since).all();
    return J({ orders: results.map(r => JSON.parse(r.data)), max: results.length ? results[results.length - 1].server_ts : since });
  }

  if (m === 'PUT' && id && /^[\w-]{8,64}$/.test(id)) {
    const raw = await req.text();
    if (raw.length > 30000) return J({ error: 'too_large' }, 413);
    let o; try { o = JSON.parse(raw); } catch { return J({ error: 'bad_json' }, 400); }
    if (o.id !== id || !Number.isFinite(o.updated)) return J({ error: 'invalid' }, 400);
    // Idempotent upsert · last-write-wins by client "updated" · never creates duplicates (id is the key)
    const now = Date.now();
    await env.DB.prepare(
      `INSERT INTO orders (id, data, updated_at, server_ts) VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at, server_ts = excluded.server_ts
       WHERE excluded.updated_at >= orders.updated_at`
    ).bind(id, raw, o.updated, now).run();
    return J({ ok: 1 });
  }
  return J({ error: 'bad_request' }, 400);
}
