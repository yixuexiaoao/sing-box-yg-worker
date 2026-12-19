import assert from 'node:assert/strict';
import { loadWorker, memoryKV, memoryAuthState, fakeCtx } from './harness.mjs';

const mod = await loadWorker();
const savedFetch = globalThis.fetch;
try {
  globalThis.fetch = async () => Response.json({ versions: ['1.14.9', '1.15.0-alpha.18'] });
  assert.deepEqual(await mod.coreVersions(), { latest: '1.14.10', prerelease: '1.15.0-beta.1' });
  globalThis.fetch = async () => { throw new Error('offline'); };
  assert.deepEqual(await mod.coreVersions(), { latest: '1.14.10', prerelease: '1.15.0-beta.1' });
  globalThis.fetch = async () => Response.json({ versions: ['1.16.0-beta.2', '1.15.0'] });
  assert.deepEqual(await mod.coreVersions(), { latest: '1.15.0', prerelease: '1.16.0-beta.2' });
} finally { globalThis.fetch = savedFetch; }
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
const plan = { ids: servers.map(s => s.id), kind: 'both', script: 'v26.12.2', agent: '1.5.0', core: '1.15.0-alpha.17' };
await api('/api/upgrades', { ...plan, core: '../1.14.8' }, 400);
await api('/api/servers/' + servers[0].id + '/call', { action: 'coreupgrade', params: { version: '1.10.7;id' } }, 400);
for (const core of ['1.10.7','1.14.8','1.14.9','1.15.0-alpha.16']) {
  const manual = await api('/api/upgrades', { ids: [servers[0].id], kind: 'corever', core });
  assert.equal(manual.core, core);
}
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
live.version = '1.15.0-alpha.18';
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

async function isolatedUpgrades() {
  const fixture = { ADMIN_PASSWORD: crypto.randomUUID(), SBYG_KV: memoryKV() };
  fixture.AUTH_STATE = memoryAuthState(mod, fixture);
  await fixture.SBYG_KV.put('servers', JSON.stringify([servers[1]]));
  let session = '';
  async function request(path, body) {
    const ctx = fakeCtx();
    const response = await mod.default.fetch(new Request('https://panel.example' + path, {
      method: body ? 'POST' : 'GET', headers: { cookie: session, 'x-sbyg': '1', 'content-type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    }), fixture, ctx);
    await ctx.flush();
    assert.equal(response.status, 200, path);
    if (response.headers.has('set-cookie')) session = response.headers.get('set-cookie').split(';')[0];
    return (await response.json()).data;
  }
  await request('/api/login', { password: fixture.ADMIN_PASSWORD });
  return {
    env: fixture, storage: fixture.AUTH_STATE._storage,
    create: (core, ids = [servers[1].id]) => request('/api/upgrades', { kind: 'corever', ids, core }),
    operate: (batch, mode, remote) => mod.recordedUpgrade(fixture, batch.id, servers[1].id, { step: 'core', mode }, () => {}, remote),
  };
}

const switchBack = await isolatedUpgrades();
const stable = await switchBack.create('1.14.9');
let sentVersion;
const switched = await switchBack.operate(stable, 'run', async (srv, action, params) => {
  if (action === 'status') return { ...initial, version: '1.15.0-beta.1' };
  sentVersion = params.version;
  return { active: true, to: sentVersion };
});
assert.equal(sentVersion, '1.14.9');
assert.equal(switched.core.state, 'done');

const crossBatch = await isolatedUpgrades();
const batches = await Promise.all([crossBatch.create('1.15.0-alpha.17'), crossBatch.create('1.15.0-alpha.18')]);
let actualVersion = initial.version, crossWrites = 0;
async function crossRemote(srv, action, params) {
  if (action === 'status') return { ...initial, version: actualVersion };
  crossWrites++;
  actualVersion = params.version;
  return { active: true, to: actualVersion };
}
const crossResults = await Promise.allSettled(batches.map(batch => crossBatch.operate(batch, 'run', crossRemote)));
assert.equal(crossResults.filter(result => result.status === 'fulfilled').length, 1);
assert.equal(crossWrites, 1, 'different batches cannot dispatch the same server concurrently');
const rejectedBatch = batches[crossResults.findIndex(result => result.status === 'rejected')];
assert.equal((await crossBatch.operate(rejectedBatch, 'retry', crossRemote)).core.state, 'done');
assert.equal(crossWrites, 2, 'a fresh preflight can perform a new operation after completion');

const aliases = await isolatedUpgrades();
const originalAliasBatch = await aliases.create('1.15.0-alpha.17');
let aliasWrites = 0;
const aliasRemote = async (srv, action) => {
  if (action === 'status') return { ...initial };
  aliasWrites++; throw new Error('fixture response lost');
};
await aliases.operate(originalAliasBatch, 'run', aliasRemote);
const aliasServer = { ...servers[1], id: 'same-endpoint-alias' };
await aliases.env.SBYG_KV.put('servers', JSON.stringify([servers[1], aliasServer]));
const aliasBatch = await aliases.create('1.15.0-alpha.18', [aliasServer.id]);
await assert.rejects(mod.recordedUpgrade(aliases.env, aliasBatch.id, aliasServer.id, { step: 'core', mode: 'run' }, () => {}, aliasRemote), /仍可能在执行/);
await aliases.env.SBYG_KV.put('servers', JSON.stringify([{ ...servers[1], port: 22341 }, aliasServer]));
const changedEndpointBatch = await aliases.create('1.15.0-alpha.19');
await assert.rejects(aliases.operate(changedEndpointBatch, 'run', aliasRemote), /仍可能在执行/);
assert.equal(aliasWrites, 1, 'server identity and endpoint aliases both share the in-flight dispatch exclusion');

const staleStatus = await isolatedUpgrades();
const staleA = await staleStatus.create('1.15.0-alpha.17'), staleB = await staleStatus.create('1.15.0-alpha.18');
let sentA, completeA, observedB, returnB;
const aSent = new Promise(resolve => { sentA = resolve; });
const aComplete = new Promise(resolve => { completeA = resolve; });
const bObserved = new Promise(resolve => { observedB = resolve; });
const bReturn = new Promise(resolve => { returnB = resolve; });
let staleWrites = 0, staleVersion = initial.version;
async function remoteA(srv, action, params) {
  if (action === 'status') return { ...initial, version: staleVersion };
  staleWrites++; sentA(); await aComplete; staleVersion = params.version;
  return { active: true, to: staleVersion };
}
async function remoteB(srv, action, params) {
  if (action === 'status') {
    const snapshot = { ...initial, version: staleVersion }; observedB(); await bReturn; return snapshot;
  }
  staleWrites++; staleVersion = params.version; return { active: true, to: staleVersion };
}
const sendingA = staleStatus.operate(staleA, 'run', remoteA);
await aSent;
const checkingB = staleStatus.operate(staleB, 'run', remoteB);
await bObserved; completeA(); await sendingA; returnB();
await assert.rejects(checkingB, /重新核对当前版本/);
assert.equal(staleWrites, 1, 'a status captured during another dispatch cannot be used after its completion');
assert.equal((await staleStatus.operate(staleB, 'retry', remoteB)).core.state, 'done');
assert.equal(staleWrites, 2);

const originalNow = Date.now;
let fixtureNow = originalNow();
Date.now = () => fixtureNow;
try {
  const uncertain = await isolatedUpgrades();
  const unknownA = await uncertain.create('1.15.0-alpha.17'), unknownB = await uncertain.create('1.15.0-alpha.18');
  let uncertainWrites = 0;
  async function lost(srv, action) {
    if (action === 'status') return { ...initial };
    uncertainWrites++; throw new Error('fixture response lost');
  }
  assert.equal((await uncertain.operate(unknownA, 'run', lost)).core.state, 'unknown');
  await assert.rejects(uncertain.operate(unknownB, 'run', lost), /仍可能在执行/);
  assert.equal(uncertainWrites, 1);
  let advanced = false;
  async function expireDuringStatus(srv, action, params) {
    if (action === 'status') {
      if (!advanced) { advanced = true; fixtureNow += 8 * 60000; }
      return { ...initial };
    }
    uncertainWrites++; return { active: true, to: params.version };
  }
  await assert.rejects(uncertain.operate(unknownB, 'retry', expireDuringStatus), /等待窗口已变化/);
  assert.equal(uncertainWrites, 1);
  assert.equal((await uncertain.operate(unknownB, 'retry', expireDuringStatus)).core.state, 'done');
  assert.equal(uncertainWrites, 2);

  const eviction = await isolatedUpgrades();
  const evicted = await eviction.create('1.15.0-alpha.17');
  await eviction.operate(evicted, 'run', async (srv, action, params) => action === 'status' ? { ...initial } : { active: true, to: params.version });
  assert.equal((await eviction.storage.list({ prefix: 'dispatch:' })).size, 2);
  fixtureNow += 8 * 60000;
  const otherServer = { ...servers[1], id: 'other-server', port: 21341 };
  await eviction.env.SBYG_KV.put('servers', JSON.stringify([servers[1], otherServer]));
  for (let i = 0; i < 20; i++) await eviction.create('1.15.0-alpha.18', [otherServer.id]);
  assert.equal(await eviction.storage.get('batch:' + evicted.id), undefined);
  assert.equal((await eviction.storage.list({ prefix: 'dispatch:' })).size, 0, 'evicting the last referencing batch removes its dispatch generation');
  assert.equal((await eviction.storage.list({ prefix: 'batch:', limit: 1000 })).size, 60);
} finally { Date.now = originalNow; }

const legacy = await isolatedUpgrades();
const legacyA = await legacy.create('1.15.0-alpha.17'), legacyB = await legacy.create('1.15.0-alpha.18'), legacyC = await legacy.create('1.15.0-alpha.19');
for (const batch of [legacyA, legacyB]) {
  const key = 'batch:' + batch.id;
  const page = await legacy.storage.get(key + ':0');
  page[0].core = { state: 'unknown', rev: 1, sent: Date.now() };
  await legacy.storage.put(key + ':0', page);
  const header = await legacy.storage.get(key);
  delete header.keepUntil;
  await legacy.storage.put(key, header);
}
await legacy.storage.delete('dispatch_ready');
let legacyWrites = 0;
const legacyRemote = (version) => async (srv, action, params) => {
  if (action === 'status') return { ...initial, version };
  legacyWrites++; return { active: true, to: params.version };
};
await assert.rejects(legacy.operate(legacyC, 'run', legacyRemote(initial.version)), /仍可能在执行/);
assert.equal((await legacy.storage.get('batch:' + legacyA.id)).keepUntil > Date.now(), true);
assert.equal((await legacy.operate(legacyA, 'check', legacyRemote('1.15.0-alpha.17'))).core.state, 'done');
await assert.rejects(legacy.operate(legacyC, 'retry', legacyRemote(initial.version)), /仍可能在执行/);
assert.equal((await legacy.operate(legacyB, 'check', legacyRemote('1.15.0-alpha.18'))).core.state, 'done');
assert.equal((await legacy.operate(legacyC, 'retry', legacyRemote(initial.version))).core.state, 'done');
assert.equal(legacyWrites, 1, 'all legacy in-flight owners must be verified before a new dispatch');
console.log('PASS cross-batch server dispatch leases, stale-preflight rejection, unknown-response waiting windows, legacy migration and bounded eviction cleanup');

const wide = await isolatedUpgrades();
const fleet = Array.from({ length: 200 }, (_, i) => ({ ...servers[0], id: 'large-' + i, port: 20000 + i }));
await wide.env.SBYG_KV.put('servers', JSON.stringify(fleet));
const wideBatch = await wide.create('1.15.0-alpha.17', fleet.map(s => s.id));
const removeKeys = wide.storage.delete.bind(wide.storage);
wide.storage.delete = async keys => {
  assert.ok(!Array.isArray(keys) || keys.length <= 128);
  return removeKeys(keys);
};
for (let i = 0; i < 20; i++) await wide.create('1.15.0-alpha.17', [fleet[0].id]);
assert.equal(await wide.storage.get('batch:' + wideBatch.id), undefined);
