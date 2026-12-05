// Kyronixx Workshop moderation service (Cloudflare Worker + KV, free plan).
// Keeps warnings and bans private (nothing of it is in the public repository) and answers:
//   GET  /v1/me                      the launcher, with the player's own GitHub token: who am I, am I banned
//   GET  /internal/status/:id        the publication Action (KX_MOD_SECRET): may this account publish
//   POST /internal/event             the Action: an automatic detection, recorded, NOT a sanction
//   POST /admin/confirm              a moderator (KX_ADMIN_SECRET): a malicious upload confirmed = a strike
//   POST /admin/ban | /admin/unban   a moderator: a ban by hand, or lifted after an appeal
//   GET  /admin/user/:id             a moderator: the record
// The sanction key is the GitHub account's number (it never changes). No IP, no hardware id is stored.
// Strikes: 1 confirmed = warning; 2 confirmed = Workshop ban (permanent unless lifted on appeal).

const APPEAL = 'https://github.com/Kyronix666/kx-workshop/issues/new?template=appeal.yml';
const BLOCKED = ['publish', 'report', 'workshop'];

const json = (o, status = 200) => new Response(JSON.stringify(o), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });

function same(a, b) { // constant-time compare of two secrets
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || !a.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
const bearer = (req) => (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');

async function record(env, id) {
  return (await env.KX_MOD.get(`user:${id}`, 'json')) ||
    { id, strikes: 0, warnings: [], events: [], banned: false };
}
async function put(env, r) { await env.KX_MOD.put(`user:${r.id}`, JSON.stringify(r)); }

function publicView(r, login) {
  const active = r.banned && (!r.until || Date.parse(r.until) > Date.now());
  return {
    login, id: r.id, banned: active,
    reason: active ? r.reason : undefined, date: active ? r.date : undefined,
    until: active ? (r.until || null) : undefined, permanent: active ? !r.until : undefined,
    blocked: active ? BLOCKED : [], appeal: active ? APPEAL : undefined,
    warnings: r.warnings.map((w) => ({ date: w.date, reason: w.reason })),
  };
}

// Light abuse limit per GitHub account and per minute (KV, best effort).
async function limited(env, key, max) {
  const k = `rl:${key}:${Math.floor(Date.now() / 60000)}`;
  const n = parseInt((await env.KX_MOD.get(k)) || '0', 10);
  if (n >= max) return true;
  await env.KX_MOD.put(k, String(n + 1), { expirationTtl: 120 });
  return false;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    try {
      if (p === '/v1/me' && req.method === 'GET') {
        const tok = bearer(req);
        if (!tok || tok.length > 255) return json({ error: 'no token' }, 401);
        // The token is checked by GitHub itself; it is not stored.
        const gh = await fetch('https://api.github.com/user', { headers: {
          authorization: `Bearer ${tok}`, accept: 'application/vnd.github+json', 'user-agent': 'kx-workshop' } });
        if (gh.status !== 200) return json({ error: 'GitHub refused the token' }, 401);
        const u = await gh.json();
        if (await limited(env, `me:${u.id}`, 30)) return json({ error: 'too many requests' }, 429);
        return json(publicView(await record(env, u.id), u.login));
      }
      if (p.startsWith('/internal/')) {
        if (!same(bearer(req), env.KX_MOD_SECRET)) return json({ error: 'forbidden' }, 403);
        const m = p.match(/^\/internal\/status\/(\d{1,12})$/);
        if (m && req.method === 'GET') {
          const r = await record(env, Number(m[1]));
          const v = publicView(r, '');
          return json({ banned: v.banned, strikes: r.strikes, events: r.events.length });
        }
        if (p === '/internal/event' && req.method === 'POST') {
          const b = await req.json();
          const r = await record(env, Number(b.user_id));
          r.events.push({ date: new Date().toISOString(), kind: String(b.kind).slice(0, 40),
            detail: String(b.detail || '').slice(0, 500) });
          r.events = r.events.slice(-50);
          await put(env, r);
          return json({ recorded: true, sanction: 'none (a moderator confirms or dismisses it)' });
        }
      }
      if (p.startsWith('/admin/')) {
        if (!same(bearer(req), env.KX_ADMIN_SECRET)) return json({ error: 'forbidden' }, 403);
        const u = p.match(/^\/admin\/user\/(\d{1,12})$/);
        if (u && req.method === 'GET') return json(await record(env, Number(u[1])));
        if (req.method !== 'POST') return json({ error: 'not found' }, 404);
        const b = await req.json();
        const r = await record(env, Number(b.user_id));
        const date = new Date().toISOString();
        if (p === '/admin/confirm') {
          r.strikes += 1;
          r.warnings.push({ date, reason: String(b.reason || 'malicious file').slice(0, 300) });
          if (r.strikes >= 2) Object.assign(r, { banned: true, date, until: null,
            reason: 'A second malicious file was confirmed: ' + String(b.reason || '').slice(0, 250) });
        } else if (p === '/admin/ban') {
          Object.assign(r, { banned: true, date, until: b.until || null, reason: String(b.reason || '').slice(0, 300) });
        } else if (p === '/admin/unban') {
          Object.assign(r, { banned: false, until: null, lifted: date, lifted_reason: String(b.reason || '').slice(0, 300) });
        } else return json({ error: 'not found' }, 404);
        await put(env, r);
        return json(r);
      }
      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: 'server error' }, 500);
    }
  },
};
