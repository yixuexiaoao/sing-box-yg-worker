import assert from 'node:assert/strict';
import { fakeCtx, loadWorker, memoryAuthState, memoryKV } from './harness.mjs';

const mod = await loadWorker();
const server = { id: 'fixture', host: '192.0.2.10', port: 18080, token: 'private-fixture-token', path: '/private-path' };
const calls = [];
const success = async (saved, action, params, timeout, socket, observe) => {
  assert.equal(saved, server);
  assert.deepEqual(params, {});
  assert.equal(timeout, 15000);
  calls.push(action);
  observe('http', 200);
  observe('authenticated');
  return action === 'ping' ? { pong: true } : { active: true };
};
let result = await mod.diagnoseServer(server, success);
assert.deepEqual(calls, ['ping', 'status']);
assert.ok(result.stages.every(stage => stage.state === 'pass'));
for (const secret of [server.host, String(server.port), server.token, server.path]) assert.ok(!JSON.stringify(result).includes(secret));

result = await mod.diagnoseServer(server, async (...args) => {
  if (args[1] === 'ping') return success(...args);
  args[5]('http', 200);
  args[5]('authenticated');
  throw new Error('权限不足：此 Token 未授予 read 权限（在 VPS 上运行 sb 选 19 修改）');
});
assert.equal(result.stages[3].state, 'warn');
assert.match(result.stages[3].detail, /未授予read/);

let attempts = 0;
result = await mod.diagnoseServer(server, async (...args) => {
  attempts++;
  args[5]('http', 404);
  throw new Error('private raw error 192.0.2.10 token');
});
assert.equal(attempts, 1);
assert.equal(result.stages[1].state, 'pass');
assert.equal(result.stages[2].state, 'unknown');
assert.equal(result.stages[3].state, 'pending');
assert.match(result.stages[2].next, /Token、API路径、IP白名单与双方系统时间/);
assert.ok(!JSON.stringify(result).includes('private raw error'));

result = await mod.diagnoseServer(server, async () => { throw new Error('socket failed at 192.0.2.10'); });
assert.equal(result.stages[1].state, 'unknown');
assert.ok(!JSON.stringify(result).includes(server.host));
result = await mod.diagnoseServer({ ...server, tokenError: 'private ciphertext' }, () => { throw new Error('must not connect'); });
assert.equal(result.stages[0].state, 'warn');
assert.ok(!JSON.stringify(result).includes('private ciphertext'));
console.log('PASS saved-server diagnostics, ping/status only, permission evidence, unified rejection and redacted summaries');

const wireCalls = [];
const keys = await mod.deriveKeys(server.token);
function socket(address) {
  let controller;
  return {
    readable: new ReadableStream({ start(value) { controller = value; } }),
    writable: new WritableStream({ async write(bytes) {
      if (new TextDecoder().decode(bytes).startsWith('POST ')) return;
      const request = await mod.unseal(JSON.parse(new TextDecoder().decode(bytes)), keys);
      wireCalls.push({ address, action: request.action, params: request.params });
      const data = request.action === 'ping' ? { pong: true } : { active: false };
      const body = JSON.stringify(await mod.seal({ ok: true, rn: request.nonce, data }, keys));
      controller.enqueue(new TextEncoder().encode('HTTP/1.0 200 OK\r\nContent-Length: ' + Buffer.byteLength(body) + '\r\n\r\n' + body));
      controller.close();
    } }),
    close() {},
  };
}
result = await mod.diagnoseServer(server, (saved, action, params, timeout, unused, observe) =>
  mod.callAgent(saved, action, params, timeout, socket, observe));
assert.ok(result.stages.every(stage => stage.state === 'pass'));
assert.match(result.stages[3].detail, /未运行/);
assert.deepEqual(wireCalls.map(call => call.action), ['ping', 'status']);

const env = { ADMIN_PASSWORD: 'diagnostic-panel-password', SBYG_KV: memoryKV() };
env.AUTH_STATE = memoryAuthState(mod, env);
let cookie = '';
async function request(path, body, signed = true) {
  const context = fakeCtx();
  const response = await mod.default.fetch(new Request('https://panel.example' + path, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-sbyg': '1', cookie: signed ? cookie : '' },
    body: JSON.stringify(body),
  }), env, context);
  await context.flush();
  return response;
}
const login = await request('/api/login', { password: env.ADMIN_PASSWORD });
assert.equal(login.status, 200);
cookie = login.headers.get('set-cookie').split(';')[0];
const added = await (await request('/api/servers', { name: 'fixture', ...server, id: undefined })).json();
const savedId = added.data[0].id;
globalThis.__connect = socket;
const before = wireCalls.length;
assert.equal((await request('/api/servers/' + savedId + '/diagnose', {}, false)).status, 401);
assert.equal((await request('/api/servers/missing/diagnose', { host: 'arbitrary.invalid' })).status, 404);
assert.equal(wireCalls.length, before);
const diagnosed = await request('/api/servers/' + savedId + '/diagnose', { host: 'arbitrary.invalid', action: 'restart' });
assert.equal(diagnosed.status, 200);
const report = (await diagnosed.json()).data;
assert.ok(report.stages.every(stage => stage.state === 'pass'));
assert.deepEqual(wireCalls.slice(before).map(call => call.action), ['ping', 'status']);
assert.ok(wireCalls.slice(before).every(call => call.address.hostname === server.host && Object.keys(call.params).length === 0));
for (const secret of [server.host, server.token, server.path]) assert.ok(!JSON.stringify(report).includes(secret));
console.log('PASS real encrypted exchange observations and authenticated saved-ID route ignores caller targets/actions');
