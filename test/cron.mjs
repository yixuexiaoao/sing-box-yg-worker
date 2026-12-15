import assert from 'node:assert/strict';
import { fakeCtx, loadWorker, memoryAuthState, memoryKV } from './harness.mjs';

const mod = await loadWorker();
const now = Date.parse('2026-12-02T10:00:00Z');
const day = '2026-12-02';
const hourKey = 'cyc:' + Math.floor(now / 3600000);
const cycle = { mode: 'month', day: 1, quotaGB: 1, alertPct: 90, source: 'proxy', count: 'both' };
const token = 'cron-local-fixture-token';
const keys = await mod.deriveKeys(token);
const encoder = new TextEncoder(), decoder = new TextDecoder();
const data = (sampled = 1) => ({ enabled: true, total: { up: sampled ? 2 * 1073741824 : 0, down: 0, sampled }, rows: [] });

async function fixture(events, options = {}) {
  const servers = Array.from({ length: options.count || 1 }, (_, index) => ({
    id: 'server-' + index, name: 'fixture-' + index, host: '192.0.2.' + (10 + index), port: 18080, token,
    cycle: options.cycle === false ? { mode: 'off' } : cycle,
  }));
  const settings = { tz: 0, reportHour: 10, trafficAlertGB: 1, monitor: { enabled: false },
    tg: { token: options.ready === false ? '' : 'fixture-bot', chat: 'fixture-chat',
      events: { daily: false, traffic: false, cycle: false, offline: false, recover: false, ...events } } };
  const env = { ADMIN_PASSWORD: 'fixture-password', SBYG_KV: memoryKV() };
  env.AUTH_STATE = memoryAuthState(mod, env);
  await env.SBYG_KV.put('servers', JSON.stringify(servers));
  await env.SBYG_KV.put('settings', JSON.stringify(settings));
  for (const server of servers) await env.SBYG_KV.put('links:' + server.id, JSON.stringify({ t: now, rev: 'fixture-rev' }));
  const state = { env, servers, calls: [], messages: [], fail: {}, responses: new Map(servers.map(s => [s.host, data()])) };
  globalThis.__connect = (address) => {
    let output;
    return {
      readable: new ReadableStream({ start(controller) { output = controller; } }),
      writable: new WritableStream({ async write(bytes) {
        if (decoder.decode(bytes).startsWith('POST ')) return;
        const request = await mod.unseal(JSON.parse(decoder.decode(bytes)), keys);
        state.calls.push({ host: address.hostname, action: request.action });
        assert.ok(['ping', 'traffic'].includes(request.action));
        const response = request.action === 'ping' ? { pong: true, rev: 'fixture-rev' } : state.responses.get(address.hostname);
        const body = JSON.stringify(await mod.seal({ rn: request.nonce, ok: !(response instanceof Error),
          data: response instanceof Error ? undefined : response, error: response instanceof Error ? 'fixture unavailable' : undefined }, keys));
        output.enqueue(encoder.encode('HTTP/1.0 200 OK\r\nContent-Length: ' + Buffer.byteLength(body) + '\r\n\r\n' + body));
        output.close();
      } }),
      close() {},
    };
  };
  globalThis.fetch = async (url, init) => {
    assert.ok(String(url).startsWith('https://api.telegram.org/botfixture-bot/'));
    const text = JSON.parse(init.body).text;
    const type = text.includes('流量日报') ? 'daily' : text.includes('上一流量周期结算') ? 'settlement'
      : text.includes('本周期流量') ? 'quota' : 'traffic';
    state.messages.push({ type, text, ok: !state.fail[type] });
    return Response.json({ ok: !state.fail[type] });
  };
  state.tick = time => mod.cronTick(env, time || now);
  state.trafficCalls = () => state.calls.filter(call => call.action === 'traffic');
  return state;
}

for (const [events, options] of [[{}, {}], [{ cycle: true, daily: true, traffic: true }, { ready: false }], [{ cycle: true }, { cycle: false }]]) {
  const state = await fixture(events, options);
  await state.tick();
  assert.equal(state.trafficCalls().length, 0);
  assert.equal(state.messages.length, 0);
  assert.equal(await state.env.SBYG_KV.get(hourKey), null);
}
{
  const state = await fixture({});
  // scheduled 使用真实时间，保持本例的节点缓存新鲜。
  await state.env.SBYG_KV.put('links:server-0', JSON.stringify({ t: Date.now(), rev: 'fixture-rev' }));
  const context = fakeCtx();
  await mod.default.scheduled({}, state.env, context);
  await context.flush();
  assert.deepEqual(state.calls.map(call => call.action), ['ping']);
}
console.log('PASS normal cron skips cycle traffic when notifications are disabled, TG is absent or cycles are off');

{
  const state = await fixture({ cycle: true });
  const periods = mod.cyclePeriods(cycle, now, 0);
  const previousKey = 'cs:server-0:' + periods.prev[0], quotaKey = 'qa:server-0:' + periods.cur[0] + ':100';
  state.fail.settlement = true;
  await state.tick();
  assert.equal(await state.env.SBYG_KV.get(previousKey), null);
  assert.equal(await state.env.SBYG_KV.get(quotaKey), '1');
  assert.equal(await state.env.SBYG_KV.get(hourKey), null);
  state.fail.settlement = false;
  await state.tick(now + 300000);
  assert.equal(await state.env.SBYG_KV.get(previousKey), '1');
  assert.equal(await state.env.SBYG_KV.get(hourKey), '1');
  assert.deepEqual(state.messages.map(message => message.type), ['settlement', 'quota', 'settlement']);
  const queried = state.trafficCalls().length;
  await state.tick(now + 600000);
  assert.equal(state.trafficCalls().length, queried);
}
{
  const state = await fixture({ cycle: true });
  state.responses.set(state.servers[0].host, new Error('fixture failure'));
  await state.tick();
  assert.equal(await state.env.SBYG_KV.get(hourKey), null);
  state.responses.set(state.servers[0].host, data());
  await state.tick(now + 300000);
  assert.equal(await state.env.SBYG_KV.get(hourKey), '1');
  assert.equal(state.messages.length, 2);
}
{
  const state = await fixture({ cycle: true });
  const periods = mod.cyclePeriods(cycle, now, 0);
  await state.env.SBYG_KV.put('cs:server-0:' + periods.prev[0], '1');
  await state.env.SBYG_KV.put('qa:server-0:' + periods.cur[0] + ':100', '1');
  await state.tick();
  assert.equal(state.messages.length, 0);
  assert.equal(await state.env.SBYG_KV.get(hourKey), '1');
}
{
  const state = await fixture({ cycle: true });
  await state.env.SBYG_KV.put(hourKey, '1');
  await state.tick();
  assert.equal(state.trafficCalls().length, 0);
}
console.log('PASS cycle send/query failures retry on the next cron and preserve independent successful settlement/quota keys');

for (const failed of ['daily', 'traffic']) {
  const state = await fixture({ daily: true, traffic: true }, { cycle: false });
  state.fail[failed] = true;
  await state.tick();
  assert.equal(await state.env.SBYG_KV.get('report:' + day + ':' + failed), null);
  assert.equal(await state.env.SBYG_KV.get('report:' + day + ':' + (failed === 'daily' ? 'traffic' : 'daily')), '1');
  state.fail[failed] = false;
  await state.tick(now + 7200000);
  assert.equal(state.messages.filter(message => message.type === failed).length, 2);
  assert.equal(state.messages.filter(message => message.type !== failed).length, 1);
  assert.equal(await state.env.SBYG_KV.get('report:' + day + ':' + failed), '1');
  const queried = state.trafficCalls().length;
  await state.tick(now + 7500000);
  assert.equal(state.trafficCalls().length, queried);
}
console.log('PASS daily report and traffic alert delivery retry independently after the original report hour');

{
  const state = await fixture({ daily: true }, { cycle: false, count: 2 });
  state.responses.set(state.servers[0].host, data(0));
  state.responses.set(state.servers[1].host, { ...data(0), enabled: false });
  await state.tick();
  assert.match(state.messages[0].text, /fixture-0：暂无采样数据/);
  assert.match(state.messages[0].text, /fixture-1：流量统计未开启/);
  assert.ok(!state.messages[0].text.includes('↑0 B'));
}
{
  const state = await fixture({ daily: true }, { cycle: false, count: 2 });
  state.responses.set(state.servers[0].host, { ...data(), total: { up: 0, down: 0, sampled: 1 } });
  state.responses.set(state.servers[1].host, { ...data(), total: { up: 0, down: 0 } });
  await state.tick();
  assert.match(state.messages[0].text, /fixture-0：↑0 B ↓0 B/);
  assert.match(state.messages[0].text, /fixture-1：↑0 B ↓0 B/);
}
{
  const state = await fixture({ traffic: true }, { cycle: false, count: 2 });
  state.responses.set(state.servers[1].host, data(0));
  await state.tick();
  assert.equal(await state.env.SBYG_KV.get('report:' + day + ':traffic'), null);
  assert.equal(await state.env.SBYG_KV.get('report:' + day + ':traffic:server-0'), '1');
  state.responses.set(state.servers[1].host, data());
  const before = state.trafficCalls().length;
  await state.tick(now + 300000);
  assert.equal(state.trafficCalls().length - before, 1);
  assert.match(state.messages[0].text, /fixture-0/);
  assert.match(state.messages[1].text, /fixture-1/);
  assert.ok(!state.messages[1].text.includes('fixture-0'));
  assert.equal(await state.env.SBYG_KV.get('report:' + day + ':traffic'), '1');
}
{
  const state = await fixture({ daily: true, traffic: true }, { cycle: false });
  await state.env.SBYG_KV.put('report:' + day, '1');
  await state.tick();
  assert.equal(state.trafficCalls().length, 0);
  assert.equal(state.messages.length, 0);
}
console.log('PASS missing samples stay unavailable, partial alerts retry only missing servers and legacy report keys suppress duplicates');

{
  const state = await fixture({ daily: true }, { cycle: false, count: 25 });
  for (const server of state.servers) state.responses.set(server.host, {
    ...data(), enabled: false, rows: Array.from({ length: 3 }, () => ({ key: 'x'.repeat(180), up: 1, down: 2 })),
  });
  const send = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    state.fail.daily = state.messages.length === 1;
    return send(url, init);
  };
  await state.tick();
  assert.ok(state.messages.length >= 3);
  assert.ok(state.messages.every(m => m.text.length <= 4096));
  assert.match(state.messages[0].text, /fixture-0：↑2\.00 GB ↓0 B（当前统计已关闭）/);
  const failed = state.messages[1].text;
  const count = state.messages.length;
  assert.equal(await state.env.SBYG_KV.get('report:' + day + ':daily'), null);
  await state.tick(now + 300000);
  assert.equal(state.messages.length, count + 1);
  assert.equal(state.messages.at(-1).text, failed);
  assert.equal(await state.env.SBYG_KV.get('report:' + day + ':daily'), '1');
}
console.log('PASS long reports retain historical traffic after collection stops and retry only undelivered servers');
