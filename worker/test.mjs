// node test.mjs : the moderation service with an in-memory KV and a fake GitHub.
import assert from 'node:assert/strict';
import w from './src/index.js';
const store = new Map();
const KX_MOD = { get: async (k, t) => { const v = store.get(k); return v == null ? null : t === 'json' ? JSON.parse(v) : v; },
                 put: async (k, v) => { store.set(k, v); } };
const env = { KX_MOD, KX_MOD_SECRET: 's'.repeat(40), KX_ADMIN_SECRET: 'a'.repeat(40) };
globalThis.fetch = async (url, o) => {
  const tok = o.headers.authorization;
  if (tok === 'Bearer good') return new Response(JSON.stringify({ id: 42, login: 'alice' }), { status: 200 });
  return new Response('{}', { status: 401 });
};
const call = (path, { method = 'GET', auth, body } = {}) => w.fetch(new Request('https://x' + path, {
  method, headers: auth ? { authorization: 'Bearer ' + auth, 'content-type': 'application/json' } : {}, body: body && JSON.stringify(body) }), env).then(async r => [r.status, await r.json()]);

let [s, b] = await call('/v1/me', { auth: 'bad' }); assert.equal(s, 401);
[s, b] = await call('/v1/me', { auth: 'good' }); assert.equal(b.banned, false); assert.equal(b.login, 'alice');
[s] = await call('/internal/status/42', { auth: 'wrong' }); assert.equal(s, 403);
[s] = await call('/admin/confirm', { method: 'POST', auth: env.KX_MOD_SECRET, body: { user_id: 42 } }); assert.equal(s, 403);
[s, b] = await call('/internal/event', { method: 'POST', auth: env.KX_MOD_SECRET, body: { user_id: 42, kind: 'threat' } });
[s, b] = await call('/internal/status/42', { auth: env.KX_MOD_SECRET }); assert.equal(b.banned, false); assert.equal(b.events, 1);
[s, b] = await call('/admin/confirm', { method: 'POST', auth: env.KX_ADMIN_SECRET, body: { user_id: 42, reason: 'trojan' } });
assert.equal(b.banned, false); assert.equal(b.strikes, 1);
[s, b] = await call('/v1/me', { auth: 'good' }); assert.equal(b.warnings.length, 1); assert.equal(b.banned, false);
[s, b] = await call('/admin/confirm', { method: 'POST', auth: env.KX_ADMIN_SECRET, body: { user_id: 42, reason: 'stealer' } });
assert.equal(b.banned, true);
[s, b] = await call('/v1/me', { auth: 'good' }); assert.equal(b.banned, true); assert.equal(b.permanent, true); assert.ok(b.appeal); assert.deepEqual(b.blocked, ['publish', 'report', 'workshop']);
[s, b] = await call('/internal/status/42', { auth: env.KX_MOD_SECRET }); assert.equal(b.banned, true);
[s, b] = await call('/admin/unban', { method: 'POST', auth: env.KX_ADMIN_SECRET, body: { user_id: 42, reason: 'appeal accepted' } });
[s, b] = await call('/v1/me', { auth: 'good' }); assert.equal(b.banned, false);
console.log('moderation service: all checks passed');
