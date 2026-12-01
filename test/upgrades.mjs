import assert from 'node:assert/strict';
import { loadWorker, memoryKV, memoryAuthState, fakeCtx } from './harness.mjs';

const mod = await loadWorker();
const env = { ADMIN_PASSWORD: crypto.randomUUID(), SBYG_KV: memoryKV() };
env.AUTH_STATE = memoryAuthState(mod, env);
let cookie = '';
async function api(path, data, expected = 200) {
  const ctx = fakeCtx();
  const result = await mod.default.fetch(new Request('https://panel.example' + path, {
    method: data ? 'POST' : 'GET', headers: { cookie, 'x-sbyg': '1', 'content-type': 'application/json' },
    body: data ? JSON.stringify(data) : undefined,
  }), env, ctx);
  await ctx.flush();
  assert.equal(result.status, expected, path);
  if (result.headers.has('set-cookie')) cookie = result.headers.get('set-cookie').split(';')[0];
  return (await result.json()).data;
}
await api('/api/upgrades', undefined, 401);
await api('/api/login', { password: env.ADMIN_PASSWORD });
const servers = Array.from({ length: 41 }, (_, i) => ({
  id: 's' + i, name: '测试 ' + i, host: 'example.test', port: 12340 + i, path: '/private-path', token: crypto.randomUUID(),
}));
await env.SBYG_KV.put('servers', JSON.stringify(servers));
const plan = { ids: servers.map(s => s.id), kind: 'both', script: 'v26.12.2', agent: '1.5.0', core: '1.14.6' };
const job = await api('/api/upgrades', plan);
const history = await api('/api/upgrades/' + job.id);
assert.deepEqual(history, job);
assert.deepEqual(history.rows.map(r => r.id), plan.ids);
assert.ok(!JSON.stringify(history).includes('private-path') && !history.rows.some(r => r.endpoint));
assert.equal((await api('/api/upgrades'))[0].count, 41);
await api('/api/upgrades', { ...plan, ids: ['absent'] }, 400);
const initial = { script_version: 'v26.12.1', agent: '1.4.13', version: '1.14.5', active: true, api: { perms: ['read', 'upgrade'] } };
const live = structuredClone(initial);
let writes = 0, logs = 0, scenario = 'success';
async function remote(srv, action, params, timeout, open, observe) {
  if (action === 'status') return structuredClone(live);
  writes++;
  if (scenario === 'lost') throw new Error('response lost');
  observe?.('authenticated');
  if (scenario === 'rollback') throw new Error('新内核运行失败，已恢复为 1.14.5');
  if (action === 'upgrade') return { to: { agent: plan.agent, script: plan.script } };
  assert.equal(params.version, plan.core);
  return { active: true, to: params.version };
}
const operation = (sid, step, mode) => mod.recordedUpgrade(env, job.id, sid, { step, mode }, () => { logs++; }, remote);
await assert.rejects(operation('s0', 'core', 'run'), /请先核对/);
const attempts = await Promise.allSettled([operation('s0', 'script', 'run'), operation('s0', 'script', 'run')]);
assert.equal(attempts.filter(a => a.status === 'fulfilled').length, 1);
assert.equal(writes, 1);
assert.equal((await operation('s0', 'script', 'check')).script.state, 'checking');
await assert.rejects(operation('s0', 'script', 'retry'), /仍可能在执行/);
live.script_version = plan.script;
live.agent = plan.agent;
assert.equal((await operation('s0', 'script', 'retry')).script.state, 'done');
assert.equal(writes, 1);
scenario = 'rollback';
assert.equal((await operation('s0', 'core', 'run')).core.state, 'rollback');
assert.equal((await operation('s0', 'core', 'check')).core.state, 'rollback');
scenario = 'lost';
assert.equal((await operation('s0', 'core', 'retry')).core.state, 'unknown');
await assert.rejects(operation('s0', 'core', 'retry'), /仍可能在执行/);
live.version = plan.core;
assert.equal((await operation('s0', 'core', 'retry')).core.state, 'done');
assert.equal(writes, 3);
assert.equal(logs, writes);
assert.equal((await operation('s40', 'script', 'run')).script.state, 'done');
live.active = false;
await assert.rejects(operation('s40', 'core', 'run'), /服务未运行/);
live.active = true;
live.version = '1.14.7';
assert.equal((await operation('s40', 'core', 'run')).core.state, 'done');
assert.equal(writes, 3);
servers[2].port += 100;
await env.SBYG_KV.put('servers', JSON.stringify(servers));
await assert.rejects(operation('s2', 'script', 'retry'), /地址已变更/);
assert.equal((await api('/api/upgrades/' + job.id)).rows[0].core.state, 'done');
const firstIdle = await api('/api/upgrades', { ...plan, ids: ['s0'] });
for (let i = 0; i < 19; i++) await api('/api/upgrades', { ...plan, ids: ['s0'] });
const recent = await api('/api/upgrades');
assert.equal(recent.length, 20);
assert.ok(recent.some(b => b.id === job.id));
assert.ok(!recent.some(b => b.id === firstIdle.id));
await api('/api/upgrades/' + firstIdle.id, undefined, 404);
console.log('PASS upgrade history persists batches, preserves order, serializes dispatch and checks versions before a retry');
console.log('PASS verified rollback, uncertain responses, inactive core, changed endpoint and completed phases are distinguished');
