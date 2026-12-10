// Cloudflare Pages Function — /api/*
// Bindings: D1 database "DB" · Secret "ACCESS_CODE"
const enc = new TextEncoder();
const J = (o, s = 200, h = {}) =>
  new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...h } });

async function hmac(secret, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const s = await crypto.subtle.sign('HMAC', k, enc.encode(msg));
  return [...new Uint8Array(s)].map(b => b.toString(16).padStart(2, '0')).join('');
}
// The session key includes the password hash, so changing the password signs out other devices
const sign = (env, pw, msg) => hmac('pq:' + env.ACCESS_CODE + (pw ? ':' + pw : ''), msg);
const hashCode = (env, code) => hmac('pw:' + env.ACCESS_CODE, code);

// Custom password hash from D1, or '' (then ACCESS_CODE is the password).
// Setting a new ACCESS_CODE secret discards the custom password (recovery).
async function savedHash(env) {
  try {
    const r = await env.DB.prepare("SELECT value FROM settings WHERE key = 'code'").first();
    const [fp, h] = (r?.value || '').split('.');
    return fp && fp === (await hashCode(env, 'fp')) ? h : '';
  } catch (e) {
    if (String(e.message).includes('no such table')) return '';
    throw e;
  }
}
const checkCode = async (env, pw, code) => (pw ? same(await hashCode(env, code), pw) : same(code, env.ACCESS_CODE));
async function session(env, pw) {
  const exp = String(Date.now() + 30 * 864e5);
  return { 'set-cookie': `sid=${exp}.${await sign(env, pw, exp)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=2592000` };
}
async function authed(req, env, pw) {
  const m = /(?:^|;\s*)sid=(\d+)\.([a-f0-9]+)/.exec(req.headers.get('cookie') || '');
  return !!m && +m[1] > Date.now() && (await sign(env, pw, m[1])) === m[2];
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
    const pw = await savedHash(env);
    if (!(await checkCode(env, pw, String(code)))) return J({ error: 'bad_code' }, 401);
    return J({ ok: 1 }, 200, await session(env, pw));
  }
  if (a === 'logout') return J({ ok: 1 }, 200, { 'set-cookie': 'sid=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0' });
  const pw = await savedHash(env);
  if (!(await authed(req, env, pw))) return J({ error: 'auth' }, 401);

  if (a === 'password' && m === 'POST') {
    await new Promise(r => setTimeout(r, 400));
    const { current = '', next = '' } = await req.json().catch(() => ({}));
    if (!(await checkCode(env, pw, String(current)))) return J({ error: 'bad_code' }, 403);
    if (!/^\d{4,12}$/.test(String(next))) return J({ error: 'invalid' }, 400);
    const h = await hashCode(env, String(next));
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)').run();
    await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('code', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .bind(`${await hashCode(env, 'fp')}.${h}`).run();
    return J({ ok: 1 }, 200, await session(env, h));
  }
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
