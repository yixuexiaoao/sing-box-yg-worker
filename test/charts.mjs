// 从 Worker 实际提供的应用脚本验证图表渲染，防止内嵌模板转义与异常数据回归。
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { loadWorker, memoryKV, fakeCtx } from './harness.mjs';

const module = await loadWorker();
const worker = module.default;
const env = { ADMIN_PASSWORD: 'chart-test-password', SBYG_KV: memoryKV() };
const page = await worker.fetch(new Request('https://panel.example/'), env, fakeCtx());
const html = await page.text();
const src = html.match(/src="(\/app\.[a-f0-9]+\.js)"/)[1];
const response = await worker.fetch(new Request('https://panel.example' + src), env, fakeCtx());
const script = await response.text();
new vm.Script(script);
const elements = { summary: { innerHTML: '' } };
const sandbox = {
  document: { getElementById: (id) => elements[id] || {}, addEventListener() {} },
  requestAnimationFrame() {},
  setTimeout() {},
};
vm.runInNewContext(script.replace(/boot\(\);\s*\}\)\(\);\s*$/, 'globalThis.renderers={chart,serverMetrics,cycleVisual,cycleDate,cardHtml,updateSummary,csvCell,permissionText,refreshOne,rangeOf,loadLatest,releaseNotesHtml,exportCsv,fmtTime,localInput,readDateTime,trafficTimeRows,sortTrafficTimes,nicAvailable,proxyAvailable,collectionHtml,trafficPrecision,serverMatches,groupNames,drawTraffic,parallelReads,renderGrid,scheduleRender,srvById,coreApiDetails,coreMigrationTip,coreDiffHtml,coreOrder,needCore,crossesCoreTemplate,upgradeErrorText,TS,S};})();'), sandbox);
const { chart, serverMetrics, cycleVisual, cycleDate, cardHtml, updateSummary, csvCell, permissionText, refreshOne, rangeOf, loadLatest, releaseNotesHtml, exportCsv, fmtTime, localInput, readDateTime, TS, S } = sandbox.renderers;

S.me = { settings: { tz: 'America/New_York' } };
const utc = Date.parse('2026-03-08T07:30:00Z');
assert.equal(fmtTime(utc), '2026-03-08 03:30:00');
assert.equal(localInput(utc), '2026-03-08T03:30');
elements.date = { value: '2026-03-08T03:30' };
assert.equal(readDateTime('date'), utc);
elements.date.value = '2026-03-08T02:30';
assert.ok(Number.isNaN(readDateTime('date')));
elements.date.value = '2026-11-01T01:30';
assert.equal(readDateTime('date'), Date.parse('2026-11-01T05:30:00Z'));
sandbox.Date = class extends Date { static now() { return Date.parse('2026-03-09T16:00:00Z'); } };
assert.deepEqual(Array.from(await rangeOf({ range: 'yesterday' })), [Date.parse('2026-03-08T05:00:00Z') / 1000, Date.parse('2026-03-09T04:00:00Z') / 1000]);
assert.deepEqual(Array.from(await rangeOf({ range: '24h' })), [Date.parse('2026-03-08T16:00:00Z') / 1000, Date.parse('2026-03-09T16:00:00Z') / 1000]);
delete sandbox.Date;
S.me = null;
const cycleData = { range: ['2026-12-01 00:00:00', '2027-01-01 00:00:00'],
  total: { up: 0, down: 0, sampled: 1 }, nic: { rx: 0, tx: 0, sampled: 0, since: '2026-01-01 00:00:00' } };
assert.equal(module.cycleUsage(cycleData, { source: 'nic', count: 'both' }).source, 'proxy');
assert.equal(module.cycleUsage(cycleData, { source: 'nic', count: 'both' }).available, true);
const noCycleSamples = { ...cycleData, total: { up: 0, down: 0, sampled: 0 } };
assert.equal(module.cycleUsage(noCycleSamples, { source: 'nic', count: 'both' }).available, false);
assert.equal(module.cycleUsage({ ...noCycleSamples, nic: { ...cycleData.nic, sampled: 1 } }, { source: 'nic', count: 'both' }).available, true);
assert.equal(module.cycleUsage({ ...noCycleSamples, nic: { ...cycleData.nic, sampled: 1 } }, { source: 'proxy', count: 'both' }).available, false);
const legacyCycle = { ...cycleData, total: { up: 0, down: 0 }, nic: { rx: 0, tx: 0, since: '2026-01-01 00:00:00' } };
assert.equal(module.cycleUsage(legacyCycle, { source: 'nic', count: 'both' }).source, 'nic');
assert.equal(module.cycleUsage(legacyCycle, { source: 'proxy', count: 'both' }).available, true);

const { trafficTimeRows, sortTrafficTimes, nicAvailable } = sandbox.renderers;
const bucket = (iso, tx = null, rx = null) => ({ t: Date.parse(iso) / 1000, up: 5, down: 10, conns: 1, ips: 1, hosts: 1, tx, rx });
const hours = [bucket('2026-11-23T15:00Z', 100, 200), bucket('2026-11-23T16:00Z', 0, 0), bucket('2026-11-24T00:00Z')];
assert.deepEqual(Array.from(sortTrafficTimes(trafficTimeRows(hours, 'hour', 'proxy', 'Asia/Shanghai')), (row) => row.key), ['2026-11-24 08:00', '2026-11-24 00:00', '2026-11-23 23:00']);
const nicHours = trafficTimeRows(hours, 'hour', 'nic', 'Asia/Shanghai');
assert.deepEqual(Array.from(nicHours, (row) => [row.up, row.down]), [[100, 200], [0, 0]]);
assert.equal(nicAvailable({ nic: { rx: 0, tx: 0, sampled: 1 } }), true);
assert.equal(nicAvailable({ nic: { rx: 0, tx: 0, sampled: 0 } }), false);
const [partialDay] = trafficTimeRows([bucket('2026-11-23T18:00Z')], 'day', 'proxy', 'Asia/Kolkata');
assert.equal(partialDay.key, '2026-11-24');
assert.equal(partialDay.start, Date.parse('2026-11-23T18:00Z') / 1000);
const overlap = sortTrafficTimes(trafficTimeRows([bucket('2026-11-01T05:00Z'), bucket('2026-11-01T06:00Z')], 'hour', 'proxy', 'America/New_York'));
assert.deepEqual(Array.from(overlap, (row) => row.key), ['2026-11-01 01:00 UTC-05:00', '2026-11-01 01:00 UTC-04:00']);
assert.equal(overlap[0].start - overlap[1].start, 3600);

const { serverMatches, groupNames, drawTraffic, parallelReads } = sandbox.renderers;
S.servers = [
  { id: 'a', name: 'Frankfurt VPS', host: '192.0.2.7', group: '欧洲', note: '日常出口' },
  { id: 'b', name: 'Tokyo VPS', host: '192.0.2.8', group: 'constructor', note: '备用' },
];
S.status = { a: { data: { active: true } }, b: { error: '暂不可达' } };
assert.equal(serverMatches(S.servers[0], ['frankfurt', '日常'], 'running'), true);
assert.equal(serverMatches(S.servers[1], ['192.0.2.8'], 'offline'), true);
assert.equal(serverMatches(S.servers[0], ['frankfurt'], 'offline'), false);
assert.equal(groupNames().find(([name]) => name === 'constructor')[1], 1);

let inFlight = 0, peakReads = 0;
assert.deepEqual(Array.from(await parallelReads([1, 2, 3, 4, 5, 6, 7, 8], 6, async (n) => {
  peakReads = Math.max(peakReads, ++inFlight);
  await Promise.resolve();
  inFlight--;
  return n * 2;
})), [2, 4, 6, 8, 10, 12, 14, 16]);
assert.equal(peakReads, 6);

for (const id of ['t-sum', 't-srvsum', 't-chart', 't-out', 't-csv', 't-pages', 't-page', 't-prev', 't-next']) {
  elements[id] = { innerHTML: '', querySelectorAll: () => [] };
}
const results = Array.from({ length: 205 }, (_, i) => ({ key: 'host-' + (i + 1), up: 1, down: 0, conns: 1, ips: 1, hosts: 1 }));
const summary = { tot: { up: 205, down: 0 }, nic: { servers: 0 }, mt: { up: 205, down: 0, conns: 205 },
  partial: [], errs: [], off: [], total: 205, range: [utc / 1000, utc / 1000 + 3600] };
drawTraffic(results, { group: 'host' }, S.servers.slice(0, 1), summary);
assert.equal((elements['t-out'].innerHTML.match(/data-drill=/g) || []).length, 100);
assert.equal(elements['t-page'].textContent, '1–100 / 205');
TS.movePage(1);
assert.ok(elements['t-out'].innerHTML.includes('>host-101</a>'));
assert.equal(elements['t-page'].textContent, '101–200 / 205');
TS.movePage(1);
assert.equal((elements['t-out'].innerHTML.match(/data-drill=/g) || []).length, 5);
assert.equal(elements['t-next'].disabled, true);
console.log('PASS server search and status filter, six concurrent reads, 205 traffic rows paginate 100/100/5');

const { renderGrid, scheduleRender, srvById } = sandbox.renderers;
let nodes = [], fullWrites = 0, replacements = 0, renderFrame;
function cardNode(id) {
  const detail = { open: false, getAttribute: () => 'ops:' + id };
  const button = {
    getAttribute: (name) => ({ 'data-act': 'refresh', 'data-id': id })[name] ?? null,
    focus: () => { sandbox.document.activeElement = button; },
  };
  const card = {
    getAttribute: () => id, detail, button,
    contains: (el) => el === button,
    querySelectorAll: (selector) => selector.endsWith('[open]') ? (detail.open ? [detail] : []) : selector.startsWith('details') ? [detail] : [button],
    replaceWith(next) { replacements++; nodes[nodes.indexOf(card)] = next; },
  };
  return card;
}
const oldTimers = { raf: sandbox.requestAnimationFrame, timeout: sandbox.setTimeout };
Object.assign(sandbox, {
  requestAnimationFrame(fn) { renderFrame = fn; },
  cancelAnimationFrame() {}, setTimeout() {}, clearTimeout() {},
});
sandbox.document.createElement = () => ({
  content: {}, set innerHTML(html) { this.content.firstElementChild = cardNode(/data-server-card="([^"]+)"/.exec(html)[1]); },
});
elements.grid = {
  contains: (el) => nodes.some((node) => node.contains(el)),
  querySelectorAll: (selector) => selector === '[data-server-card]' ? nodes : nodes.flatMap((node) => node.querySelectorAll(selector)),
  set innerHTML(html) { fullWrites++; nodes = Array.from(html.matchAll(/data-server-card="([^"]+)"/g), ([, id]) => cardNode(id)); },
};
S.servers = Array.from({ length: 100 }, (_, i) => ({ id: 'server-' + i, name: '服务器 ' + i, host: '192.0.2.7' }));
S.status = Object.fromEntries(S.servers.map((s) => [s.id, { data: { active: true } }]));
renderGrid();
const untouched = nodes[19], changed = nodes[18];
changed.detail.open = true;
sandbox.document.activeElement = changed.button;
assert.equal(srvById('server-18'), S.servers[18]);
S.status['server-18'] = { data: { active: false } };
scheduleRender('server-18');
scheduleRender('server-18');
renderFrame();
assert.equal(fullWrites, 1);
assert.equal(replacements, 1);
assert.equal(nodes[19], untouched);
assert.notEqual(nodes[18], changed);
assert.equal(nodes[18].detail.open, true);
assert.equal(sandbox.document.activeElement, nodes[18].button);
S.serverState = 'running';
renderGrid();
assert.equal(nodes.length, 99);
S.status['server-18'] = { data: { active: true } };
scheduleRender('server-18');
renderFrame();
assert.equal(fullWrites, 3);
assert.equal(nodes.length, 100);
S.serverState = '';
S.servers = [{ id: 'server-18', name: '更新的名称' }];
assert.equal(srvById('server-18').name, '更新的名称');
assert.equal(srvById('server-19'), undefined);
delete elements.grid;
delete sandbox.document.activeElement;
delete sandbox.document.createElement;
sandbox.requestAnimationFrame = oldTimers.raf;
sandbox.setTimeout = oldTimers.timeout;
console.log('PASS one of 100 server cards is replaced on a status update, preserving focus and details; status membership reconciles');


const { coreApiDetails, coreOrder, needCore, crossesCoreTemplate, upgradeErrorText } = sandbox.renderers;
const diff = sandbox.renderers.coreDiffHtml;
assert.match(diff('1.14.10','1.14.10'), /版本相同/);
assert.match(diff('', '1.14.10'), /待确认/);
const stableDiff = diff('1.14.9','1.14.12',{'1.14.12':'<bad>', '1.14.11-beta.1':'skip me'});
assert.match(stableDiff, /移除 CCM/);
assert.match(stableDiff, /&lt;bad&gt;/);
assert.doesNotMatch(stableDiff, /skip me|<bad>/);
const tip = sandbox.renderers.coreMigrationTip;
assert.equal(tip(undefined,'1.15.0-beta.6'),'');
assert.equal(tip({'wg-legacy':1},'1.14.11'),'');
assert.match(tip({'wg-tagged':1},'1.14.11'),/对端标签/);
assert.match(tip({'masque-legacy':1},'1.15.0-beta.5'),/反转/);
assert.match(diff('1.15.0-beta.4','1.15.0-beta.6'),/allowed_ips/);
const back = diff('1.15.0-beta.4','1.15.0-beta.2');
assert.match(back, /降级/);
assert.match(back, /route_only/);
assert.doesNotMatch(back, /IKEv2/);
assert.match(diff('1.10.7','1.14.10'),/切换配置模板/);
assert.match(diff('1.14.10','1.15.0-beta.4'), /IKEv2/);
assert.equal(coreOrder('1.14.5', '1.14.6'), -1);
assert.equal(coreOrder('1.14.6', '1.14.6'), 0);
assert.equal(coreOrder('1.15.0-alpha.2', '1.14.6'), 1);
assert.equal(coreOrder('1.14.6-rc.10', '1.14.6'), -1);
assert.equal(coreOrder('1.14.6-beta.9', '1.14.6-beta.10'), -1);
assert.equal(coreOrder('1.14.6-alpha.500', '1.14.6-beta.1'), -1);
assert.equal(coreOrder('unknown', '1.14.6'), null);
assert.equal(needCore({ version: '1.15.0-alpha.2' }, '1.14.6'), false);
assert.equal(needCore({ version: '1.14.5' }, '1.14.6'), true);
assert.equal(crossesCoreTemplate('1.10.7', '1.14.6'), true);
assert.equal(crossesCoreTemplate('1.14.6', '1.10.7'), true);
assert.equal(crossesCoreTemplate('1.14.5', '1.14.6'), false);
assert.match(upgradeErrorText('权限不足：此 Token 未授予 upgrade 权限'), /未允许远程升级/);
assert.match(upgradeErrorText('HTTP Error 503: Backend.max_conn reached'), /下载源暂时繁忙/);
assert.equal(coreApiDetails({ core_apis: { clash_configured: false, native_configured: false },
  core_features: { 'ikev2-client': 1, 'masque-static': 1, 'masque-client': 2, 'tailscale': '<bad>', password: 1 } }),
  'Clash API 未配置 · 原生 gRPC API 未配置 · IKEv2 客户端 ×1 · MASQUE 客户端 ×2 · 其中静态地址 ×1');
assert.equal(coreApiDetails({ traffic: { enabled: true } }), '');
assert.equal(coreApiDetails({ core_apis: { clash_configured: true, native_configured: true }, traffic: { enabled: false } }),
  'Clash API 已配置 · 原生 gRPC API 已配置');
assert.equal(coreApiDetails({ core_apis: { clash_configured: true, native_configured: false }, traffic: { enabled: true } }),
  'Clash API sbagent 采集已配置 · 原生 gRPC API 未配置');
console.log('PASS core version and channel comparisons, legacy template warnings, safe API indicators and upgrade errors');

S.servers = [{ id: 'old' }, { id: 'current' }, { id: 'unknown' }];
S.status = { old: { data: { script_version: 'v26.11.4.3', agent: '1.4.6' } }, current: { data: { script_version: 'v26.11.19' } } };
S.latest = { releases: [
  { version: 'v26.11.19', notes: ['newest <release>'] },
  { version: 'v26.11.4.4', notes: ['patch release'] },
  { version: 'v26.11.4.3', notes: ['installed release'] },
  { version: 'v26.11.4.2', notes: ['older release'] },
] };
const recentNotes = releaseNotesHtml(['old']);
assert.ok(recentNotes.includes('newest &lt;release&gt;') && recentNotes.includes('patch release'));
assert.ok(!recentNotes.includes('installed release') && !recentNotes.includes('older release'));
assert.ok(!recentNotes.includes('最低版本'));
assert.ok(releaseNotesHtml().includes('按当前范围最低版本'));
assert.equal(releaseNotesHtml(['current']), '');
assert.equal(releaseNotesHtml(['unknown']), '');
S.latest = { notes: ['legacy notes'] };
assert.equal(releaseNotesHtml(['old']), '');
S.servers = [];
S.status = {};

const upgradeServer = { id: 'upgrade', name: '待更新', host: '192.0.2.1', port: 1234, cycle: { mode: 'off' } };
S.latest = { script: 'v26.11.19', agent: '1.4.6' };
S.status.upgrade = { data: { active: true, script_version: 'v26.11.18', agent: '1.4.5' } };
const upgradeCard = cardHtml(upgradeServer);
assert.ok(upgradeCard.includes('VPS 脚本 / agent 可升级'));
assert.ok(upgradeCard.indexOf('升级服务器') < upgradeCard.indexOf('<details'));
assert.equal((upgradeCard.match(/data-act="upgrade"/g) || []).length, 1);
S.status.upgrade.data.agent = '1.4.6';
assert.ok(cardHtml(upgradeServer).includes('升级服务器'));
S.status.upgrade.data.script_version = 'v26.11.19';
assert.ok(!cardHtml(upgradeServer).includes('升级服务器'));
S.latest = null;
assert.ok(!cardHtml(upgradeServer).includes('升级服务器'));
elements['latest-status'] = { textContent: '' };
sandbox.fetch = async () => Response.json({ ok: true, data: { script: 'v26.11.19', agent: '1.4.6', stale: true } });
await loadLatest();
assert.ok(elements['latest-status'].textContent.includes('缓存结果'));
sandbox.fetch = async () => Response.json({ ok: false, error: '测试请求失败' }, { status: 502 });
await assert.rejects(loadLatest(true), /测试请求失败/);
assert.ok(elements['latest-status'].textContent.includes('版本检查失败'));
sandbox.fetch = async () => Response.json({ ok: true, data: { script: 'v26.11.19', agent: '1.4.6' } });
await loadLatest(true);
assert.equal(elements['latest-status'].textContent, '');
S.latest = null;

assert.equal(csvCell(' @示例'), '"’ @示例"');
assert.equal(csvCell('＝示例'), '"’＝示例"');
assert.equal(csvCell('节点, "名称"'), '"节点, ""名称"""');
assert.equal(csvCell(25), '25');
assert.equal(permissionText(['read', '<未知权限>']), '只读、&lt;未知权限&gt;');

assert.equal(chart([]), '');
const zero = chart([{ key: '2026-11-18', up: 0, down: 0 }]);
assert.ok(zero.includes('合计 0 B'));
assert.ok(!/NaN|Infinity/.test(zero));
assert.equal((zero.match(/tabindex="0"/g) || []).length, 1);
const numeric = chart([{ key: '2026-11-18', up: '1024', down: '3072' }]);
assert.ok(numeric.includes('合计 4.00 KB'));
assert.ok(numeric.includes('height:25%'));
assert.ok(numeric.includes('height:75%'));
const invalid = chart([{ key: '"><img src=x onerror=alert(1)>', up: -5, down: Infinity }]);
assert.ok(!invalid.includes('<img'));
assert.ok(invalid.includes('&lt;img'));
assert.ok(!/NaN|Infinity|height:-/.test(invalid));
const many = chart(Array.from({ length: 2000 }, (_, i) => ({ key: String(i), up: i, down: i * 2 })));
assert.equal((many.match(/data-chart-detail=/g) || []).length, 2000);
assert.equal((many.match(/tabindex="0"/g) || []).length, 1);

assert.ok(serverMetrics({ mem: { MemTotal: 1024, MemAvailable: 256 } }).includes('--usage:75%'));
assert.ok(serverMetrics({ mem: { MemTotal: 1024 } }).includes('内存数据不可用'));
assert.ok(serverMetrics({ mem: { MemTotal: 1024, MemAvailable: -2 } }).includes('--usage:100%'));
assert.ok(!serverMetrics({ load: ['<img>'] }).includes('<img>'));
S.cycles.test = { cur: { start: 1, end: 2, used: 120, quota: 100, pct: 120 }, prev: {} };
const cycle = cycleVisual({ id: 'test', cycle: { mode: 'month', alertPct: 80 } });
assert.ok(cycle.includes('width:100%'));
assert.ok(cycle.includes('120%'));
assert.ok(cycle.includes('var(--bad)'));
assert.ok(cycle.includes('本月流量'));
assert.ok(cycle.includes('超额 20 B'));
S.cycles.test = { tz: 8, cur: { start: Date.UTC(2026, 10, 9, 16), end: Date.UTC(2026, 11, 9, 16), used: 20, quota: 100, pct: 20, source: 'nic' }, prev: {} };
assert.ok(cycleVisual({ id: 'test', cycle: { mode: 'month', count: 'max', alertPct: 80, source: 'nic' } }).includes('2026-12-10 重置'));
assert.ok(cycleVisual({ id: 'test', cycle: { mode: 'days', count: 'max', alertPct: 80, source: 'nic' } }).includes('本周期流量'));
assert.ok(cycleVisual({ id: 'test', cycle: { mode: 'month', count: 'max', alertPct: 80, source: 'nic' } }).includes('剩余 80 B'));
Object.assign(S.cycles.test.cur, { partial: true, since: '2026-11-11 08:00:00' });
assert.ok(cycleVisual({ id: 'test', cycle: { mode: 'month', source: 'nic' } }).includes('网卡从 2026-11-11 开始记录'));
S.cycles.test.cur.partial = false;
assert.ok(cycleVisual({ id: 'none', cycle: { mode: 'off' } }).includes('设置流量周期'));
S.cycles.test.cur.available = false;
assert.ok(cycleVisual({ id: 'test', cycle: { mode: 'month' } }).includes('暂无可用数据'));
assert.ok(!cycleVisual({ id: 'test', cycle: { mode: 'month' } }).includes('请开启流量统计'));
assert.ok(cycleVisual({ id: 'test', cycle: { mode: 'month' } }, { traffic: { enabled: false } }).includes('请开启流量统计'));
S.status.offline = { error: '连接超时' };
assert.ok(cardHtml({ id: 'offline', name: '离线', host: '192.0.2.1', port: 1234, cycle: { mode: 'off' } }).includes('设置流量周期'));
S.cycles.test.cur = { ...S.cycles.test.cur, available: true, used: 0, quota: 0, pct: null, source: 'proxy' };
const noQuota = cycleVisual({ id: 'test', cycle: { mode: 'month', source: 'nic' } });
assert.ok(noQuota.includes('未设配额') && noQuota.includes('网卡数据不可用，当前使用代理流量'));
assert.ok(!noQuota.includes('剩余') && !noQuota.includes('超额'));
assert.equal(cycleDate(Date.UTC(2026, 10, 30, 16), 8), '2026-12-01');
assert.equal(cycleDate(Date.UTC(2026, 10, 1, 0), -8), '2026-10-31');
S.servers = [{ id: 'a', group: 'one' }, { id: 'b', group: 'two' }, { id: 'c' }, { id: 'd' }];
S.status = { a: { data: { active: true } }, b: { data: { active: false } }, c: { error: 'offline' } };
updateSummary();
assert.ok(elements.summary.innerHTML.includes('运行中 1 台，服务停止 1 台，离线 1 台，待检测 1 台'));
S.groupFilter = 'one';
updateSummary();
assert.ok(elements.summary.innerHTML.includes('运行中 1 台，服务停止 0 台，离线 0 台，待检测 0 台'));
const pending = [];
sandbox.fetch = (url) => new Promise((resolve) => pending.push({ url, resolve }));
S.servers = [{ id: 'refresh', cycle: { mode: 'month' } }];
const oldRefresh = refreshOne('refresh');
const newRefresh = refreshOne('refresh');
S.servers = S.servers.map((server) => ({ ...server, group: 'new-group' }));
pending[1].resolve(Response.json({ ok: true, data: { active: true, hostname: 'new-status' } }));
await new Promise(setImmediate);
assert.equal(pending[2].url, '/api/servers/refresh/cycle');
pending[2].resolve(Response.json({ ok: true, data: { cur: { used: 42 } } }));
await newRefresh;
pending[0].resolve(Response.json({ ok: true, data: { active: false, hostname: 'stale-status' } }));
await oldRefresh;
assert.equal(S.status.refresh.data.hostname, 'new-status');
assert.equal(S.cycles.refresh.cur.used, 42);
assert.equal(pending.length, 3);
const ranges = rangeOf({ scope: 's:refresh', range: 'pcycle' });
pending[3].resolve(Response.json({ ok: true, data: { prev: { start: 1000, end: 9000, queryEnd: 8000 } } }));
assert.deepEqual(Array.from(await ranges), [1, 8]);
const versionsOnly = refreshOne('refresh', true);
pending[4].resolve(Response.json({ ok: true, data: { active: true, version: '1.14.6' } }));
await versionsOnly;
assert.equal(pending.length, 5);
assert.equal(S.cycles.refresh.cur.used, 42);
console.log('PASS version check with cached cycle uses a status request and preserves the cycle data');
let csvUrlReleased, finishDownload, clicked = false;
const link = { click() { clicked = true; } };
sandbox.document.createElement = () => link;
sandbox.Blob = Blob;
sandbox.URL = { createObjectURL: () => 'blob:traffic', revokeObjectURL: (url) => { csvUrlReleased = url; } };
sandbox.setTimeout = (fn) => { finishDownload = fn; };
TS.group = 'day';
TS.rows = [{ servers: ['test'], key: '2026-11-20', up: 1, down: 2, conns: 1, ips: 1, hosts: 1 }];
exportCsv();
assert.ok(clicked && link.download === 'traffic-day.csv');
assert.equal(csvUrlReleased, undefined);
finishDownload();
assert.equal(csvUrlReleased, 'blob:traffic');
TS.source = 'nic';
let nicCsv;
sandbox.URL.createObjectURL = (blob) => { nicCsv = blob; return 'blob:nic'; };
exportCsv();
assert.equal(link.download, 'traffic-nic-day.csv');
assert.match(await nicCsv.text(), /^server,key,tx,rx,total/);
const { collectionHtml, proxyAvailable, trafficPrecision } = sandbox.renderers;
S.me = { settings: { tz: 'Asia/Shanghai' } };
const committed = Date.parse('2026-12-01T00:00:00Z') / 1000;
const gapState = { version: 1, running: true, last_commit: committed, history_since: committed - 3600,
  paused: true, pause_since: committed + 60,
  persisted: true, gaps: [{ start: committed + 60, end: null, precision: 'pending' }] };
assert.match(collectionHtml({}, null, true), /采集状态未知/);
assert.match(collectionHtml({ collection: gapState }, null, true), /采集暂停.*2026-12-01 08:01:00/);
assert.match(collectionHtml({ collection: gapState }, null, true), /最后成功入账 2026-12-01 08:00:00/);
assert.match(collectionHtml({ collection: gapState }, [committed, committed + 3600], false), /等待恢复后补差/);
const recovered = { ...gapState, paused: false, pause_since: null,
  gaps: [{ start: committed + 60, end: committed + 120, precision: 'estimated' }] };
assert.match(collectionHtml({ collection: recovered }, [committed, committed + 3600], false), /累计计数补差，小时分布及连接归属为估算/);
assert.doesNotMatch(collectionHtml({ collection: recovered }, [committed + 3600, committed + 7200], false), /已恢复区间/);
assert.equal(trafficPrecision(recovered, committed, committed + 3600), 'estimated');
assert.equal(trafficPrecision(recovered, committed + 3600, committed + 7200), '');
assert.equal(trafficPrecision(null, committed, committed + 3600), 'unknown');
assert.equal(trafficPrecision(recovered, committed - 7200, committed - 3600), 'unknown');
assert.match(collectionHtml({ collection: recovered }, [committed - 7200, committed], false), /更早的完整性未知/);
const proxyGap = { ...recovered, proxy_unavailable_since: committed + 60,
  gaps: [{ start: committed + 60, end: null, precision: 'unknown', source: 'proxy' }] };
assert.equal(trafficPrecision(proxyGap, committed, committed + 3600, 'proxy'), 'unknown');
assert.equal(trafficPrecision(proxyGap, committed, committed + 3600, 'nic'), '');
assert.match(collectionHtml({ collection: proxyGap }, null, false), /代理采集源不可用.*代理采集缺口.*代理累计差额未知/);
assert.doesNotMatch(collectionHtml({ collection: { ...recovered, error: 'http://operator:credential@example.invalid/' } }, null, false), /credential/);
assert.match(chart([{ key: '2026-12-01 08:00', up: 1, down: 0, precision: 'estimated' }]), /含累计补差，时点及归属为估算/);
assert.equal(proxyAvailable({ total: { up: 0, down: 0, sampled: 1 } }), true);
assert.equal(proxyAvailable({ total: { up: 0, down: 0, sampled: 0 } }), false);
assert.equal(proxyAvailable({ total: { up: 0, down: 0 } }), null);
assert.equal(trafficTimeRows([{ t: committed, up: 0, down: 0, conns: 0, proxySampled: 1 }], 'hour', 'proxy', 'Asia/Shanghai').length, 1);
assert.equal(trafficTimeRows([{ t: committed, up: 0, down: 0, conns: 0, proxySampled: 0 }], 'hour', 'proxy', 'Asia/Shanghai').length, 0);
assert.match(collectionHtml({ collection: { ...recovered, persisted: false, truncated: true,
  gaps: [{ start: committed, end: committed + 60, precision: 'unknown' }] } }, null, false), /重启前后的累计差额未知/);
assert.match(collectionHtml({ collection: { ...recovered, persisted: false, truncated: true } }, null, false), /仅保留最近 32 段.*尚未持久化/);
S.me = { settings: { tz: 'America/New_York' } };
assert.match(collectionHtml({ collection: recovered }, null, true), /2026-11-30 19:00:00/);
S.me = null;
console.log('PASS 页面脚本语法、图表、CSV 与转义、内存、周期配额/时区/缺失数据和分组汇总');
