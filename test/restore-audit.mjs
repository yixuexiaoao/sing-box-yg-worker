import assert from 'node:assert/strict';
import { fakeCtx, loadWorker, memoryKV, memoryAuthState } from './harness.mjs';

const mod = await loadWorker();
async function panel() {
  const env = { ADMIN_PASSWORD: crypto.randomUUID(), SBYG_KV: memoryKV() };
  const authentication = memoryAuthState(mod, env);
  const importState = memoryAuthState(mod, env);
  env.AUTH_STATE = { ...authentication, get(id) { return (id === 'import-confirm-v1' ? importState : authentication).get(id); } };
  let cookie = '';
  async function request(path, body, status = 200) {
    const ctx = fakeCtx();
    const response = await mod.default.fetch(new Request('https://panel.example' + path, {
      method: body ? 'POST' : 'GET',
      headers: { cookie, 'x-sbyg': '1', 'content-type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    }), env, ctx);
    await ctx.flush();
    assert.equal(response.status, status, path);
    const next = response.headers.get('set-cookie');
    if (next) cookie = next.split(';')[0];
    return response.json();
  }
  await request('/api/login', { password: env.ADMIN_PASSWORD });
  return { env, request, importState };
}

const source = await panel();
const server = { name: 'fixture', host: '192.0.2.101', port: 7134, path: '/test', token: crypto.randomUUID(),
  cycle: { mode: 'month', day: 7, quotaGB: 128 } };
const [original] = (await source.request('/api/servers', server)).data;
await source.request('/api/subs', {
  name: 'example', servers: [original.id], names: { [original.id + '|VLESS']: 'renamed', 'c|0': 'custom' },
  exclude: [original.id + '|VMess'], custom: ['trojan://test@fixture.example:443#node'],
});
const backup = await source.request('/api/export', { password: source.env.ADMIN_PASSWORD });
for (const existing of [false, true]) {
  const target = await panel();
  if (existing) await target.request('/api/servers', server);
  await target.request('/api/import', backup);
  const [restored] = (await target.request('/api/servers')).data;
  const [sub] = (await target.request('/api/subs')).data;
  assert.deepEqual(restored.cycle, original.cycle);
  assert.deepEqual(sub.servers, [restored.id]);
  assert.deepEqual(sub.names, { [restored.id + '|VLESS']: 'renamed', 'c|0': 'custom' });
  assert.deepEqual(sub.exclude, [restored.id + '|VMess']);
}
console.log('PASS restore subscriptions, node names, exclusions and billing cycle on new and existing servers');

const previewTarget = await panel();
await previewTarget.request('/api/servers', { ...server, name: 'current-name' });
const changedBackup = { ...backup, servers: [{ ...backup.servers[0], token: crypto.randomUUID() }] };
const beforePreview = structuredClone(previewTarget.env.SBYG_KV._map);
const difference = (await previewTarget.request('/api/import/preview', { data: changedBackup })).data;
assert.equal(difference.updated, 1);
assert.equal(difference.subs, 1);
assert.deepEqual(previewTarget.env.SBYG_KV._map, beforePreview, 'preview and cancellation have zero KV writes');
assert.ok(difference.items[0].changes.some((change) => change.field === 'Token'));
assert.ok(!JSON.stringify(difference).includes(changedBackup.servers[0].token));
assert.ok(!JSON.stringify(difference).includes(server.token));
const preserve = (await previewTarget.request('/api/import/preview', { data: changedBackup, selected: ['sub:0'] })).data;
assert.equal(preserve.updated, 0);
assert.equal(preserve.subs, 1, 'retained matching server can satisfy imported subscription references');
assert.equal(preserve.items[0].reason, '保留当前配置');
await previewTarget.request('/api/import/confirm', { data: changedBackup, selected: preserve.selected, previewHash: difference.previewHash }, 409);
assert.deepEqual(previewTarget.env.SBYG_KV._map, beforePreview, 'a changed selection cannot reuse an earlier confirmation');
let serverWrites = 0, subscriptionWrites = 0;
const targetPut = previewTarget.env.SBYG_KV.put.bind(previewTarget.env.SBYG_KV);
previewTarget.env.SBYG_KV.put = async (key, ...args) => {
  if (key === 'servers') serverWrites++;
  if (key === 'subs') subscriptionWrites++;
  return targetPut(key, ...args);
};
const confirmations = await Promise.all(Array.from({ length: 2 }, () => previewTarget.request('/api/import/confirm', { data: changedBackup, selected: difference.selected, previewHash: difference.previewHash })));
const imported = confirmations[0].data;
assert.deepEqual(confirmations[1].data, imported);
assert.equal(serverWrites, 1);
assert.equal(subscriptionWrites, 1);
assert.deepEqual(imported, { added: 0, updated: 1, subs: 1, skipped: 0 });
const restoredPreviewSub = (await previewTarget.request('/api/subs')).data[0];
const restoredPreviewServer = (await previewTarget.request('/api/servers')).data[0];
assert.deepEqual(restoredPreviewSub.servers, [restoredPreviewServer.id]);
const postImport = structuredClone(previewTarget.env.SBYG_KV._map);
await previewTarget.request('/api/import/confirm', { data: changedBackup, selected: difference.selected, previewHash: difference.previewHash });
assert.deepEqual(previewTarget.env.SBYG_KV._map, postImport, 'stale and repeated confirmation performs zero writes');
await previewTarget.request('/api/import/confirm', { data: changedBackup, selected: [], previewHash: difference.previewHash }, 409);
assert.deepEqual(previewTarget.env.SBYG_KV._map, postImport, 'a replay cannot change the selected payload');
const duplicatePreview = (await previewTarget.request('/api/import/preview', { data: changedBackup })).data;
assert.equal(duplicatePreview.items[0].reason, '配置相同');
assert.match(duplicatePreview.items[1].reason, /ID 已存在/);
const freshTarget = await panel();
const missingDependency = (await freshTarget.request('/api/import/preview', { data: backup, selected: ['sub:0'] })).data;
assert.equal(missingDependency.subs, 0);
assert.match(missingDependency.items[1].reason, /服务器未导入/);
const invalidPreview = (await freshTarget.request('/api/import/preview', { data: { servers: [null, { ...server, token: '' }, server], subs: [{ custom: ['invalid-secret-link'] }] } })).data;
assert.equal(invalidPreview.added, 1);
assert.equal(invalidPreview.skipped, 3);
assert.ok(!JSON.stringify(invalidPreview).includes('invalid-secret-link'));
const selectedNone = (await freshTarget.request('/api/import/preview', { data: backup, selected: [] })).data;
const beforeNone = structuredClone(freshTarget.env.SBYG_KV._map);
await freshTarget.request('/api/import/confirm', { data: backup, selected: [], previewHash: selectedNone.previewHash });
assert.deepEqual(freshTarget.env.SBYG_KV._map, beforeNone, 'confirming an empty selection performs zero writes');
const stale = (await freshTarget.request('/api/import/preview', { data: backup })).data;
await freshTarget.request('/api/servers', { ...server, host: '192.0.2.102' });
const beforeStale = structuredClone(freshTarget.env.SBYG_KV._map);
await freshTarget.request('/api/import/confirm', { data: backup, selected: stale.selected, previewHash: stale.previewHash }, 409);
assert.deepEqual(freshTarget.env.SBYG_KV._map, beforeStale);
console.log('PASS import differences, token redaction, per-item preservation, dependencies, invalid-item reasons, zero-write cancellation and stale confirmation');

const partialTarget = await panel();
const expiredHash = '0'.repeat(32) + '.' + 'a'.repeat(43);
await partialTarget.importState._storage.put('confirmation:' + expiredHash, { state: 'done' });
await partialTarget.request('/api/import/confirm', { data: backup, selected: [], previewHash: expiredHash }, 409);
partialTarget.importState._storage.transaction = () => { throw new Error('import must not execute inside a retryable storage transaction'); };
const partialPut = partialTarget.env.SBYG_KV.put.bind(partialTarget.env.SBYG_KV);
let rejectSubscriptions = true, partialServerWrites = 0, partialSubWrites = 0;
partialTarget.env.SBYG_KV.put = async (key, ...args) => {
  if (key === 'servers') partialServerWrites++;
  if (key === 'subs') {
    partialSubWrites++;
    if (rejectSubscriptions) { rejectSubscriptions = false; throw new Error('fixture rejects the second configuration key'); }
  }
  return partialPut(key, ...args);
};
const partialPlan = (await partialTarget.request('/api/import/preview', { data: backup })).data;
const partialBody = { data: backup, selected: partialPlan.selected, previewHash: partialPlan.previewHash };
const interrupted = await partialTarget.request('/api/import/confirm', partialBody, 409);
assert.match(interrupted.error, /服务器配置已写入/);
const [writtenServer] = (await partialTarget.request('/api/servers')).data;
assert.ok(writtenServer);
assert.equal((await partialTarget.request('/api/subs')).data.length, 0);
await partialTarget.request('/api/import/confirm', partialBody, 409);
assert.equal(partialServerWrites, 1);
assert.equal(partialSubWrites, 1, 'replaying the failed confirmation cannot repeat the external write');
const records = await partialTarget.importState._storage.list({ prefix: 'confirmation:' });
assert.equal([...records.values()][0].state, 'partial');
assert.ok(!JSON.stringify([...records]).includes(server.token));
assert.equal((await partialTarget.env.AUTH_STATE._storage.list({ prefix: 'confirmation:' })).size, 0, 'import state lives outside the administrator object');
await partialTarget.request('/api/servers', { ...server, host: '192.0.2.103', name: 'unrelated-new-server' });
const recoveryPlan = (await partialTarget.request('/api/import/preview', { data: backup })).data;
assert.equal(await partialTarget.importState._storage.get('confirmation:' + expiredHash), undefined);
assert.equal(recoveryPlan.added, 0);
assert.equal(recoveryPlan.updated, 0);
assert.equal(recoveryPlan.subs, 1);
const recoveryBody = { data: backup, selected: recoveryPlan.selected, previewHash: recoveryPlan.previewHash };
await Promise.all([partialTarget.request('/api/import/confirm', recoveryBody), partialTarget.request('/api/import/confirm', recoveryBody)]);
assert.equal(partialServerWrites, 2, 'recovery must preserve the existing server list without rewriting it');
assert.equal(partialSubWrites, 2);
assert.equal((await partialTarget.request('/api/servers')).data.length, 2);
assert.deepEqual((await partialTarget.request('/api/subs')).data[0].servers, [writtenServer.id]);

const firstKeyTarget = await panel();
const firstPlan = (await firstKeyTarget.request('/api/import/preview', { data: backup })).data;
const firstPut = firstKeyTarget.env.SBYG_KV.put.bind(firstKeyTarget.env.SBYG_KV);
let rejectFirst = true;
firstKeyTarget.env.SBYG_KV.put = async (key, ...args) => {
  if (key === 'servers' && rejectFirst) { rejectFirst = false; throw new Error('fixture rejects the first configuration key'); }
  return firstPut(key, ...args);
};
await firstKeyTarget.request('/api/import/confirm', { data: backup, selected: firstPlan.selected, previewHash: firstPlan.previewHash }, 409);
const freshPlan = (await firstKeyTarget.request('/api/import/preview', { data: backup })).data;
assert.notEqual(freshPlan.previewHash, firstPlan.previewHash, 'a fresh preview can recover even when no configuration key changed');
await firstKeyTarget.request('/api/import/confirm', { data: backup, selected: freshPlan.selected, previewHash: freshPlan.previewHash });
assert.equal((await firstKeyTarget.request('/api/servers')).data.length, 1);
assert.equal((await firstKeyTarget.request('/api/subs')).data.length, 1);

const slowTarget = await panel();
const slowPlan = (await slowTarget.request('/api/import/preview', { data: backup })).data;
const slowPut = slowTarget.env.SBYG_KV.put.bind(slowTarget.env.SBYG_KV);
let reachedWrite, releaseWrite;
const waiting = new Promise((resolve) => { reachedWrite = resolve; });
const release = new Promise((resolve) => { releaseWrite = resolve; });
slowTarget.env.SBYG_KV.put = async (key, ...args) => {
  if (key === 'subs') { reachedWrite(); await release; }
  return slowPut(key, ...args);
};
const importing = slowTarget.request('/api/import/confirm', { data: backup, selected: slowPlan.selected, previewHash: slowPlan.previewHash });
await waiting;
let deadline;
try {
  await Promise.race([
    slowTarget.request('/api/servers'),
    new Promise((_, reject) => { deadline = setTimeout(() => reject(new Error('import blocked administrator authentication')), 1000); }),
  ]);
} finally { clearTimeout(deadline); releaseWrite(); }
await importing;
console.log('PASS isolated import coordinator avoids retryable transactions, records partial writes without tokens, permits safe re-preview recovery and leaves authentication responsive');

const encryptedTarget = await panel();
const originalDataKey = 'fixture-original-data-key';
encryptedTarget.env.DATA_KEY = originalDataKey;
await encryptedTarget.request('/api/servers', server);
await encryptedTarget.request('/api/servers', { ...server, host: '192.0.2.104', name: 'keep-encrypted' });
const encryptedBefore = JSON.parse(await encryptedTarget.env.SBYG_KV.get('servers'));
const unchangedEncrypted = (await encryptedTarget.request('/api/import/preview', { data: [server] })).data;
assert.equal(unchangedEncrypted.updated, 0);
for (const changedKey of ['fixture-incorrect-data-key', undefined]) {
  encryptedTarget.env.DATA_KEY = changedKey;
  const beforeKeyChange = structuredClone(encryptedTarget.env.SBYG_KV._map);
  await encryptedTarget.request('/api/import/confirm', { data: [server], selected: unchangedEncrypted.selected, previewHash: unchangedEncrypted.previewHash }, 409);
  assert.deepEqual(encryptedTarget.env.SBYG_KV._map, beforeKeyChange, 'DATA_KEY changes invalidate the exact preview before any configuration write');
}
encryptedTarget.env.DATA_KEY = 'fixture-incorrect-data-key';
const unreadable = (await encryptedTarget.request('/api/import/preview', { data: [server] })).data;
assert.match(unreadable.items[0].changes.find((change) => change.field === 'Token').before, /无法解密/);
assert.ok(!JSON.stringify(unreadable).includes(server.token));
assert.ok(!JSON.stringify(unreadable).includes(originalDataKey));
const preserveUnreadable = (await encryptedTarget.request('/api/import/preview', { data: [server], selected: [] })).data;
await encryptedTarget.request('/api/import/confirm', { data: [server], selected: [], previewHash: preserveUnreadable.previewHash });
assert.deepEqual(JSON.parse(await encryptedTarget.env.SBYG_KV.get('servers')), encryptedBefore);
const newEncryptedServer = { ...server, host: '192.0.2.105', name: 'new-encrypted' };
const addEncrypted = (await encryptedTarget.request('/api/import/preview', { data: [newEncryptedServer] })).data;
await encryptedTarget.request('/api/import/confirm', { data: [newEncryptedServer], selected: addEncrypted.selected, previewHash: addEncrypted.previewHash });
const encryptedAfter = JSON.parse(await encryptedTarget.env.SBYG_KV.get('servers'));
for (const saved of encryptedBefore) assert.equal(encryptedAfter.find((entry) => entry.id === saved.id).token, saved.token, 'unreadable existing ciphertext remains unchanged when adding another server');
encryptedTarget.env.DATA_KEY = originalDataKey;
for (const saved of encryptedBefore) assert.equal(await mod.decSecret(encryptedTarget.env, saved.token), server.token);

const snapshotTarget = await panel();
const snapshotPlan = (await snapshotTarget.request('/api/import/preview', { data: backup })).data;
const putRecord = snapshotTarget.importState._storage.put.bind(snapshotTarget.importState._storage);
let insertedDuringPreparation = false;
snapshotTarget.importState._storage.put = async (key, record) => {
  if (key.startsWith('confirmation:') && record.state === 'applying' && !insertedDuringPreparation) {
    insertedDuringPreparation = true;
    await snapshotTarget.request('/api/servers', { ...server, host: '192.0.2.106', name: 'concurrent-before-write' });
  }
  return putRecord(key, record);
};
const snapshotError = await snapshotTarget.request('/api/import/confirm', { data: backup, selected: snapshotPlan.selected, previewHash: snapshotPlan.previewHash }, 409);
assert.match(snapshotError.error, /此次确认未写入/);
assert.deepEqual((await snapshotTarget.request('/api/servers')).data.map((entry) => entry.name), ['concurrent-before-write']);
assert.equal((await snapshotTarget.request('/api/subs')).data.length, 0);

const betweenKeys = await panel();
const betweenPlan = (await betweenKeys.request('/api/import/preview', { data: backup })).data;
const writeKey = betweenKeys.env.SBYG_KV.put.bind(betweenKeys.env.SBYG_KV);
let insertedBetweenKeys = false;
betweenKeys.env.SBYG_KV.put = async (key, ...args) => {
  await writeKey(key, ...args);
  if (key === 'servers' && !insertedBetweenKeys) {
    insertedBetweenKeys = true;
    await betweenKeys.request('/api/subs', { name: 'concurrent-subscription', servers: [], custom: [] });
  }
};
const betweenError = await betweenKeys.request('/api/import/confirm', { data: backup, selected: betweenPlan.selected, previewHash: betweenPlan.previewHash }, 409);
assert.match(betweenError.error, /服务器配置已写入/);
assert.match(betweenError.error, /已保留最新订阅/);
assert.deepEqual((await betweenKeys.request('/api/subs')).data.map((entry) => entry.name), ['concurrent-subscription']);
const recoveredBetween = (await betweenKeys.request('/api/import/preview', { data: backup })).data;
await betweenKeys.request('/api/import/confirm', { data: backup, selected: recoveredBetween.selected, previewHash: recoveredBetween.previewHash });
assert.deepEqual((await betweenKeys.request('/api/subs')).data.map((entry) => entry.name).sort(), ['concurrent-subscription', 'example']);
console.log('PASS DATA_KEY-bound previews, explicit unreadable-token comparisons, ciphertext preservation and detection of concurrent edits before and between import writes');

const adminPreview = await panel();
await adminPreview.request('/api/subs', { name: 'disabled-expired', servers: [], custom: ['trojan://fixture@example.test:443#node'], enabled: false, expires: Date.now() - 1000 });
const adminSub = (await adminPreview.request('/api/subs')).data[0];
const statKey = 'substat:' + adminSub.id;
await adminPreview.env.SBYG_KV.put(statKey, JSON.stringify({ hits: 7, ips: [{ ip: '192.0.2.20', n: 7 }] }));
const originalStats = await adminPreview.env.SBYG_KV.get(statKey);
await adminPreview.env.SBYG_KV.put('settings', JSON.stringify({ tg: { token: 'test-bot-token', chat: 'test-chat', events: { panel: true, sub_ip: true } } }));
const originalFetch = globalThis.fetch;
let notifications = 0;
globalThis.fetch = async () => { notifications++; throw new Error('unexpected notification'); };
try {
  const content = (await adminPreview.request('/api/subs/' + adminSub.id + '/preview', {})).data;
  assert.equal(content.enabled, false);
  assert.equal(content.expired, true);
  assert.deepEqual(content.lines, await mod.buildSubLines(adminPreview.env, adminSub));
  assert.equal(await adminPreview.env.SBYG_KV.get(statKey), originalStats);
  assert.equal(notifications, 0);
} finally { globalThis.fetch = originalFetch; }
const auditEntries = await adminPreview.env.SBYG_KV.list({ prefix: 'a:' });
assert.ok(auditEntries.keys.some((key) => key.metadata.a === '预览订阅'));
const denied = await mod.default.fetch(new Request('https://panel.example/api/subs/' + adminSub.id + '/preview', { method: 'POST', headers: { 'x-sbyg': '1' }, body: '{}' }), adminPreview.env, fakeCtx());
assert.equal(denied.status, 401);
assert.equal(await adminPreview.env.SBYG_KV.get(statKey), originalStats);
console.log('PASS authenticated preview of disabled/expired subscriptions matches renderer, preserves access statistics, suppresses notifications and records audit');

const audit = await panel();
const expected = [];
for (let i = 0; i < 203; i++) {
  const name = 'page-test-' + String(i).padStart(3, '0');
  expected.push(name);
  await audit.env.SBYG_KV.put('a:' + name, '', { metadata: { t: Date.now(), k: 'op', a: name, s: '', m: '' } });
}
let cursor = '';
const seen = [];
do {
  const page = (await audit.request('/api/audit?q=page-test&cursor=' + encodeURIComponent(cursor))).data;
  seen.push(...page.items.map((item) => item.a));
  cursor = page.cursor;
} while (cursor);
assert.deepEqual(seen, expected);
console.log('PASS paginated audit returns all 203 matching rows once');

const subscriptions = memoryKV();
const fixtures = Array.from({ length: 20 }, (_, i) => ({ id: 'server-' + i, name: 'server-' + i }));
await subscriptions.put('servers', JSON.stringify(fixtures));
for (const server of fixtures) {
  await subscriptions.put('links:' + server.id, JSON.stringify({ links: [{ name: 'vless-reality', link: 'vless://fixture@example.test:443#' + server.id }] }));
}
let active = 0, peak = 0;
const read = subscriptions.get.bind(subscriptions);
subscriptions.get = async (key) => {
  if (!key.startsWith('links:')) return read(key);
  active++;
  peak = Math.max(peak, active);
  await new Promise((resolve) => setTimeout(resolve, 2));
  try { return await read(key); } finally { active--; }
};
const lines = await mod.buildSubLines({ SBYG_KV: subscriptions }, {
  servers: fixtures.map((s) => s.id).reverse(), protos: [], custom: [],
});
assert.equal(peak, 5);
assert.deepEqual(lines, fixtures.map((s) => 'vless://fixture@example.test:443#' + s.id).reverse());
console.log('PASS subscription cache reads use five concurrent jobs and preserve subscription order');
