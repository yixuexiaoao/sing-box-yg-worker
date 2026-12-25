// sing-box-yg-worker：Cloudflare Worker 多服务器管理面板
// 配合 sing-box-yg 脚本的 sbagent API（主菜单19）使用：访问日志、流量统计、一键重置参数、订阅管理、审计日志与 TG 通知
// 绑定：KV 命名空间 SBYG_KV；机密变量 ADMIN_PASSWORD（面板登录密码）；Cron 触发器（wrangler.toml 已配置每5分钟）
// 与服务器通信：cloudflare:sockets 直连 IP:端口，报文 AES-256-CBC + HMAC-SHA256 加密签名，带时间戳与 nonce 防重放
import { connect } from 'cloudflare:sockets';

const VERSION = '1.10.0';
// 服务器升级以此仓库为准（与 sbagent 内置的升级地址一致）
const UPSTREAM = 'https://raw.githubusercontent.com/yixuexiaoao/sing-box-yg/main';
const GB = 1073741824;
const LOGIN_MAX_FAIL = 10;
const COOKIE = '__Host-sbyg_s';
const enc = new TextEncoder();
const dec = new TextDecoder();
const READ_ACTIONS = ['ping', 'status', 'logs', 'stats', 'peers', 'rawlog', 'leakcheck', 'traffic', 'apilog'];
const ACTIONS = new Set(READ_ACTIONS.concat(['links', 'reset', 'restart', 'logon', 'logoff', 'clearlog', 'logprune',
  'logpolicy', 'schedule', 'leakconf', 'trafficon', 'trafficoff', 'trafficpurge', 'trafficconf', 'upgrade', 'coreupgrade']));
const ACTION_NAMES = {
  links: '查看节点链接', reset: '重置参数', restart: '重启Sing-box', logon: '开启连接日志', logoff: '关闭连接日志',
  clearlog: '清空日志', logprune: '按时间删除日志', logpolicy: '修改日志策略', schedule: '设置定时重置',
  leakconf: '设置泄露检测', trafficon: '开启流量统计', trafficoff: '关闭流量统计', trafficpurge: '清理流量记录',
  trafficconf: '修改流量保留天数', upgrade: '升级 sing-box-yg', coreupgrade: '升级/切换 sing-box 内核',
};
const TG_EVENTS = {
  login_ok: '登录成功', login_fail: '登录失败/被拒绝', ops: '服务器操作（重置/重启/修改设置）',
  panel: '面板变更（设置/服务器/订阅/导出）', offline: '服务器离线', recover: '服务器恢复',
  daily: '每日流量报告', traffic: '流量超额告警', cycle: '流量周期结算/配额告警', sub_ip: '订阅被新IP访问',
};
const DEFAULT_SETTINGS = {
  title: 'Sing-box-yg 管理面板',
  tz: 8,
  sessionHours: 12,
  loginAllow: [],
  totp: false,
  tg: { token: '', chat: '', events: { login_ok: true, login_fail: true, ops: true, panel: true, offline: true, recover: true, daily: false, traffic: true, cycle: true, sub_ip: false } },
  geo: 'ipwhois',
  monitor: { enabled: true, failCount: 2 },
  reportHour: 9,
  trafficAlertGB: 0,
  auditDays: 30,
  linkCacheHours: 24,
};

export default {
  async fetch(request, env, ctx) {
    let response;
    try {
      response = await route(request, env, ctx);
    } catch (e) {
      response = e instanceof PanelError
        ? json({ ok: false, error: e.message }, e.status)
        : json({ ok: false, error: '服务内部错误，请检查 Worker 运行状态' }, 500);
    }
    // 只有明确标记的静态资源沿用公共缓存策略。
    const headers = response.headers;
    if (!headers.has('cache-control')) headers.set('cache-control', 'no-store');
    headers.set('x-content-type-options', 'nosniff');
    headers.set('referrer-policy', 'no-referrer');
    headers.set('x-frame-options', 'DENY');
    return response;
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(cronTick(env).catch((e) => console.error('cron', e)));
  },
};

// ------------------------------------------------------------------ 路由
async function route(request, env, ctx) {
  const url = new URL(request.url);
  const p = url.pathname;
  const m = request.method;
  if (m === 'GET' && (p === '/' || p === '/index.html')) return page();
  if (m === 'GET' && /^\/app\.[0-9a-f]{8}\.js$/.test(p)) return appScript(p);
  if (m === 'GET' && p.startsWith('/sub/')) return serveSub(request, env, ctx, p.slice(5));
  if (!p.startsWith('/api/')) return new Response('Not Found', { status: 404 });
  if (!env.ADMIN_PASSWORD) throw httpError(500, '未设置 ADMIN_PASSWORD 机密变量，请在 Worker 设置中添加');
  if (!env.SBYG_KV) throw httpError(500, '未绑定 KV 命名空间 SBYG_KV，请在 Worker 设置中绑定');
  if (m !== 'GET') {
    // 写操作：自定义请求头 + 同源检查，防止 CSRF
    const origin = request.headers.get('origin');
    if (request.headers.get('x-sbyg') !== '1' || (origin && origin !== url.origin)) throw httpError(403, 'forbidden');
  }
  const who = { ip: clientIp(request), cc: (request.cf && request.cf.country) || '', ua: (request.headers.get('user-agent') || '').slice(0, 100) };
  const auth = await authState(env, { op: 'status' });
  const publicApi = p === '/api/pre' || (m === 'POST' && (p === '/api/login' || p === '/api/logout'));
  if (!publicApi && !(await checkSession(request, env, auth))) throw httpError(401, '未登录或登录已过期');
  if (p === '/api/logout' && m === 'POST') return json({ ok: true }, 200, { 'set-cookie': COOKIE + '=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0' });
  const settings = await getSettings(env, auth);
  if (p === '/api/pre') return json({ ok: true, title: settings.title, totp: !!settings.totp });
  if (p === '/api/login' && m === 'POST') return login(request, env, ctx, who, settings);

  const note = (kind, act, extra) => logEvent(env, ctx, settings, who, kind, act, extra);

  if (p === '/api/me') return json({ ok: true, version: VERSION, ip: who.ip, cc: who.cc, settings: publicSettings(settings), events: TG_EVENTS, weakPassword: String(env.ADMIN_PASSWORD).length < 12, dataEncrypted: !!env.DATA_KEY, secretError: await secretProblem(env, settings) });
  if (p === '/api/latest') return json({ ok: true, data: await latestVersions(env, url.searchParams.get('refresh') === '1') });
  if (p === '/api/settings' && m === 'POST') {
    const body = await readJson(request);
    const next = sanitizeSettings(body, settings, who.ip);
    if (next.auditDays < settings.auditDays) await requireTotp(env, settings, body && body.totpCode, '缩短审计日志保留天数', undefined, who);
    await putSettings(env, next);
    note('panel', '修改面板设置', { ok: true });
    return json({ ok: true, settings: publicSettings(next) });
  }
  if (p === '/api/settings/tgtest' && m === 'POST') {
    const r = await tgSend(settings, '✅ 测试消息：TG 通知配置正常');
    if (!r.ok) throw httpError(400, 'TG 发送失败：' + r.error);
    return json({ ok: true });
  }
  if (p === '/api/logout-all' && m === 'POST') {
    await authState(env, { op: 'logout-all' });
    note('panel', '退出所有设备', { ok: true });
    return json({ ok: true }, 200, { 'set-cookie': COOKIE + '=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0' });
  }
  if (p.startsWith('/api/totp/') && m === 'POST') return totpRoute(p.slice(10), request, env, settings, note, who);

  if (p === '/api/servers' && m === 'GET') return json({ ok: true, data: (await getServers(env, false)).map(publicServer) });
  if (p === '/api/servers' && m === 'POST') {
    const body = await readJson(request);
    const data = await saveServer(env, body);
    note('panel', body.id ? '修改服务器' : '添加服务器', { srv: body.name || body.host, ok: true });
    return json({ ok: true, data });
  }
  if (p === '/api/export' && m === 'POST') {
    const body = await readJson(request);
    if (!(await guardedCheck(env, who, { password: body && body.password }))) {
      note('panel', '导出配置', { ok: false, msg: '密码错误' });
      throw httpError(403, '密码错误');
    }
    note('panel', '导出配置（含Token）', { ok: true });
    const data = { version: VERSION, time: Date.now(), servers: (await getServers(env)).map(({ _enc, tokenError, ...x }) => x), subs: await getSubs(env) };
    return new Response(JSON.stringify(data, null, 2), {
      headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'content-disposition': 'attachment; filename="sbyg-backup.json"' },
    });
  }
  if (p === '/api/import' && m === 'POST') {
    const r = await importData(env, await readJson(request));
    note('panel', '导入配置', { ok: true, msg: JSON.stringify(r) });
    return json({ ok: true, data: r });
  }
  if (p === '/api/import/preview' && m === 'POST') {
    const plan = await planImport(env, (await readJson(request)) || {});
    return json({ ok: true, data: plan.view });
  }
  if (p === '/api/import/confirm' && m === 'POST') {
    const body = (await readJson(request)) || {};
    const { replayed, ...result } = await confirmImport(env, { data: body.data, selected: body.selected, previewHash: body.previewHash });
    if (!replayed && (result.added || result.updated || result.subs)) note('panel', '导入配置', { ok: true, msg: JSON.stringify(result) });
    return json({ ok: true, data: result });
  }
  if (p === '/api/servers/group' && m === 'POST') {
    const body = (await readJson(request)) || {};
    const group = String(body.group || '').trim().slice(0, 32);
    const ids = Array.isArray(body.ids) ? body.ids : [];
    const list = await getServers(env, false);
    list.forEach((s) => { if (ids.includes(s.id)) s.group = group; });
    await putServers(env, list);
    note('panel', '设置服务器分组', { ok: true, msg: (group || '未分组') + ' · ' + ids.length + ' 台' });
    return json({ ok: true, data: list.map(publicServer) });
  }
  if (p === '/api/groups/rename' && m === 'POST') {
    const body = (await readJson(request)) || {};
    const from = String(body.from || ''), to = String(body.to || '').trim().slice(0, 32);
    const list = await getServers(env, false);
    list.forEach((s) => { if ((s.group || '') === from) s.group = to; });
    await putServers(env, list);
    note('panel', '重命名分组', { ok: true, msg: (from || '未分组') + ' → ' + (to || '未分组') });
    return json({ ok: true, data: list.map(publicServer) });
  }
  if (p === '/api/geo' && m === 'POST') {
    const body = (await readJson(request)) || {};
    return json({ ok: true, data: await geoLookup(env, ctx, settings, Array.isArray(body.ips) ? body.ips : []) });
  }
  if (p === '/api/subs/nodes' && m === 'GET') {
    const ids = (url.searchParams.get('ids') || '').split(',').filter(Boolean).slice(0, 200);
    return json({ ok: true, data: await subNodes(env, ids) });
  }
  let mm = p.match(/^\/api\/servers\/([\w-]+)\/diagnose$/);
  if (mm && m === 'POST') {
    return json({ ok: true, data: await diagnoseServer(await getServer(env, mm[1])) });
  }
  mm = p.match(/^\/api\/servers\/([\w-]+)\/cycle$/);
  if (mm && m === 'POST') {
    return json({ ok: true, data: await serverCycle(await getServer(env, mm[1]), settings, Date.now()) });
  }
  mm = p.match(/^\/api\/servers\/([\w-]+)$/);
  if (mm && m === 'DELETE') {
    const list = await getServers(env, false);
    const srv = list.find((s) => s.id === mm[1]);
    await putServers(env, list.filter((s) => s.id !== mm[1]));
    await env.SBYG_KV.delete('links:' + mm[1]);
    note('panel', '删除服务器', { srv: srv ? srv.name : mm[1], ok: true });
    return json({ ok: true });
  }
  mm = p.match(/^\/api\/servers\/([\w-]+)\/call$/);
  if (mm && m === 'POST') {
    const srv = await getServer(env, mm[1]);
    const body = await readJson(request);
    if (!body || !ACTIONS.has(body.action)) throw httpError(400, '不支持的操作');
    const params = body.params && typeof body.params === 'object' && !Array.isArray(body.params) ? body.params : {};
    const t0 = Date.now();
    const audited = !READ_ACTIONS.includes(body.action);
    if (body.action === 'coreupgrade') {
      let version = String(params.version || 'latest').trim().replace(/^v/, '');
      if (version === 'latest' || version === 'prerelease') {
        version = (await coreVersions(AbortSignal.timeout(10000)))[version];
      }
      if (!coreVersionAllowed(version)) throw httpError(400, '内核版本格式错误');
      params.version = version;
    }
    try {
      const needsRestart = ['reset', 'upgrade', 'coreupgrade', 'trafficon', 'trafficoff'].includes(body.action);
      const data = await agentCall(env, srv, body.action, params, needsRestart ? 300000 : 60000);
      if (audited) note('op', ACTION_NAMES[body.action] || body.action, { srv: srv.name, ok: true, msg: params.items || params.mode || '' });
      return json({ ok: true, data, ms: Date.now() - t0 });
    } catch (e) {
      if (audited) note('op', ACTION_NAMES[body.action] || body.action, { srv: srv.name, ok: false, msg: e.message });
      throw e;
    }
  }
  if (p === '/api/links' && m === 'GET') return json({ ok: true, data: await linkOverview(env) });
  if (p === '/api/links/refresh' && m === 'POST') {
    const body = (await readJson(request)) || {};
    const only = Array.isArray(body.ids) ? new Set(body.ids.map(String)) : null;
    const servers = (await getServers(env)).filter((s) => !only || only.has(s.id));
    const res = await mapLimit(servers, 5, async (s) => {
      try { const c = await refreshLinks(env, s); return { id: s.id, ok: true, count: c.links.length }; } catch (e) { return { id: s.id, ok: false, error: e.message }; }
    });
    return json({ ok: true, data: res });
  }

  if (p === '/api/subs' && m === 'GET') return json({ ok: true, data: await subsView(env, url.origin) });
  if (p === '/api/subs' && m === 'POST') {
    const body = await readJson(request);
    await saveSub(env, body);
    note('panel', body.id ? '修改订阅' : '新建订阅', { msg: String(body.name || '').slice(0, 40), ok: true });
    return json({ ok: true, data: await subsView(env, url.origin) });
  }
  if (p === '/api/subs/rotate-all' && m === 'POST') {
    const subs = await getSubs(env);
    subs.forEach((s) => { s.token = randHex(16); s.rotated = Date.now(); });
    await env.SBYG_KV.put('subs', JSON.stringify(subs));
    note('panel', '重置全部订阅链接', { ok: true, msg: subs.length + ' 个' });
    return json({ ok: true, data: await subsView(env, url.origin) });
  }
  mm = p.match(/^\/api\/subs\/([\w-]+)\/preview$/);
  if (mm && m === 'POST') {
    const sub = (await getSubs(env)).find((s) => s.id === mm[1]);
    if (!sub) throw httpError(404, '订阅不存在');
    const lines = await buildSubLines(env, sub);
    note('panel', '预览订阅', { ok: true, msg: sub.name, notify: false });
    return json({ ok: true, data: { lines, enabled: sub.enabled !== false, expired: !!(sub.expires && Date.now() > sub.expires), expires: sub.expires || 0 } });
  }
  mm = p.match(/^\/api\/subs\/([\w-]+)(\/rotate)?$/);
  if (mm) {
    const subs = await getSubs(env);
    const sub = subs.find((s) => s.id === mm[1]);
    if (!sub) throw httpError(404, '订阅不存在');
    if (m === 'DELETE' && !mm[2]) {
      await env.SBYG_KV.put('subs', JSON.stringify(subs.filter((s) => s.id !== sub.id)));
      await env.SBYG_KV.delete('substat:' + sub.id);
      note('panel', '删除订阅', { msg: sub.name, ok: true });
      return json({ ok: true, data: await subsView(env, url.origin) });
    }
    if (m === 'POST' && mm[2]) {
      sub.token = randHex(16);
      sub.rotated = Date.now();
      await env.SBYG_KV.put('subs', JSON.stringify(subs));
      await env.SBYG_KV.delete('substat:' + sub.id);
      note('panel', '重置订阅链接', { msg: sub.name, ok: true });
      return json({ ok: true, data: await subsView(env, url.origin) });
    }
  }

  if (p === '/api/audit' && m === 'GET') return json({ ok: true, data: await listAudit(env, url.searchParams) });
  if (p === '/api/upgrades' && m === 'GET') return json({ ok: true, data: await upgradeLedger(env, { op: 'list' }) });
  if (p === '/api/upgrades' && m === 'POST') {
    const batch = await createUpgradeBatch(env, await readJson(request, 32768));
    return json({ ok: true, data: batch });
  }
  const history = p.match(/^\/api\/upgrades\/([a-f0-9-]{36})(?:\/([\w-]+))?$/);
  if (history && m === 'GET' && !history[2]) {
    return json({ ok: true, data: await upgradeLedger(env, { op: 'detail', id: history[1] }) });
  }
  if (history && m === 'POST' && history[2]) {
    const result = await recordedUpgrade(env, history[1], history[2], await readJson(request, 1024), note);
    return json({ ok: true, data: result });
  }
  if (p === '/api/audit/purge' && m === 'POST') {
    const body = (await readJson(request)) || {};
    await requireTotp(env, settings, body.code, '删除审计日志', note, who);
    const r = await purgeAudit(env, body);
    note('panel', '清理审计日志', { ok: true, msg: '删除 ' + r.deleted + ' 条' });
    return json({ ok: true, data: r });
  }
  if (p === '/api/health' && m === 'GET') return json({ ok: true, data: await kvJson(env, 'health', {}) });
  throw httpError(404, 'not found');
}

function json(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...headers },
  });
}

class PanelError extends Error {}
function httpError(status, message) {
  const e = new PanelError(message);
  e.status = status;
  return e;
}

async function readJson(request, limit) {
  try {
    if (!limit) return await request.json();
    if (Number(request.headers.get('content-length')) > limit) throw httpError(413, '请求体过大');
    if (!request.body) throw httpError(400, '请求体不是有效的 JSON');
    const reader = request.body.getReader();
    const bytes = new Uint8Array(limit);
    let length = 0;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (length + value.byteLength > limit) {
          reader.cancel().catch(() => {});
          throw httpError(413, '请求体过大');
        }
        bytes.set(value, length);
        length += value.byteLength;
      }
    } finally {
      reader.releaseLock();
    }
    return JSON.parse(dec.decode(bytes.subarray(0, length)));
  } catch (e) {
    if (e.status) throw e;
    throw httpError(400, '请求体不是有效的 JSON');
  }
}

async function kvJson(env, key, def) {
  const v = await env.SBYG_KV.get(key);
  if (!v) return def;
  try { return JSON.parse(v); } catch (_) { return def; }
}

function clientIp(request) {
  return request.headers.get('cf-connecting-ip') || 'unknown';
}

function randHex(n) {
  return hex(crypto.getRandomValues(new Uint8Array(n)));
}

async function mapLimit(items, limit, fn) {
  // Worker 单次请求同时打开的出站连接有限：最多 limit 个同时进行，完成一个立即开始下一个
  // （原先按批等待：一批中有一台慢或超时，同批其余连接空闲也要等它结束）
  const out = new Array(items.length);
  let next = 0;
  const run = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
  return out;
}

// ------------------------------------------------------------------ 设置
async function getSettings(env, auth) {
  const s = await kvJson(env, 'settings', {});
  const out = { ...DEFAULT_SETTINGS, ...s };
  out.tg = { ...DEFAULT_SETTINGS.tg, ...(s.tg || {}) };
  // 解密失败（DATA_KEY 丢失/被修改）不能让整个面板不可用：Token 视为未设置，保留密文，页面提示原因
  try { out.tg.token = await decSecret(env, out.tg.token); } catch (e) { out._tgEnc = out.tg.token; out.tg.token = ''; out._secretErr = e.message; }
  out.tg.events = { ...DEFAULT_SETTINGS.tg.events, ...((s.tg && s.tg.events) || {}) };
  out.monitor = { ...DEFAULT_SETTINGS.monitor, ...(s.monitor || {}) };
  out.totp = (auth || await authState(env, { op: 'status' })).totp;
  return out;
}

function publicSettings(s) {
  const { _tgEnc, _secretErr, ...rest } = s;
  return { ...rest, tg: { chat: s.tg.chat, events: s.tg.events, tokenSet: !!(s.tg.token || _tgEnc) } };
}

function num(v, lo, hi, name) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < lo || n > hi) throw httpError(400, name + '需在 ' + lo + '~' + hi + ' 之间');
  return n;
}

function validTimeZone(value) {
  if (typeof value === 'number' || (typeof value === 'string' && /^[-+]?\d+(\.\d+)?$/.test(value.trim()))) {
    return num(value, -12, 14, 'UTC 偏移');
  }
  if (typeof value === 'string' && value.length <= 80 && /^(?:UTC|[A-Za-z][\w+-]*(?:\/[\w+-]+)+)$/i.test(value.trim())) {
    try { return new Intl.DateTimeFormat('en', { timeZone: value.trim() }).resolvedOptions().timeZone; }
    catch (e) { if (!(e instanceof RangeError)) throw e; }
  }
  throw httpError(400, '请选择有效的时区，如 Asia/Shanghai，或输入 -12 至 14 的 UTC 偏移小时');
}

function sanitizeSettings(b, cur, myIp) {
  if (!b || typeof b !== 'object') throw httpError(400, '参数错误');
  const s = JSON.parse(JSON.stringify(cur));
  if (b.title !== undefined) s.title = String(b.title).slice(0, 40) || DEFAULT_SETTINGS.title;
  if (b.tz !== undefined) s.tz = validTimeZone(b.tz);
  if (b.sessionHours !== undefined) s.sessionHours = Math.round(num(b.sessionHours, 1, 720, '会话有效期'));
  if (b.reportHour !== undefined) s.reportHour = Math.round(num(b.reportHour, 0, 23, '报告时间'));
  if (b.trafficAlertGB !== undefined) s.trafficAlertGB = num(b.trafficAlertGB, 0, 1e6, '流量告警阈值');
  if (b.auditDays !== undefined) s.auditDays = Math.round(num(b.auditDays, 1, 3650, '审计日志保留天数'));
  if (b.linkCacheHours !== undefined) s.linkCacheHours = Math.round(num(b.linkCacheHours, 1, 720, '节点缓存刷新间隔'));
  if (b.geo !== undefined) {
    if (!['ipapi', 'ipwhois', 'off'].includes(b.geo)) throw httpError(400, 'IP归属地数据源错误');
    s.geo = b.geo;
  }
  if (b.monitor) {
    s.monitor.enabled = !!b.monitor.enabled;
    s.monitor.failCount = Math.round(num(b.monitor.failCount, 1, 20, '离线判定次数'));
  }
  if (b.loginAllow !== undefined) {
    const list = (Array.isArray(b.loginAllow) ? b.loginAllow : String(b.loginAllow).split(/[\s,，]+/)).map((x) => String(x).trim()).filter(Boolean);
    for (const c of list) if (!parseCidr(c)) throw httpError(400, 'IP/网段格式错误：' + c);
    if (list.length && !list.some((c) => ipInCidr(myIp, c))) throw httpError(400, '当前登录IP ' + myIp + ' 不在白名单内，保存后将无法登录，请先加入');
    s.loginAllow = list;
  }
  if (b.tg) {
    if (b.tg.token !== undefined && b.tg.token !== '') {
      if (!/^\d{5,}:[\w-]{20,}$/.test(b.tg.token)) throw httpError(400, 'TG Bot Token 格式错误');
      s.tg.token = b.tg.token;
    }
    if (b.tg.clearToken) s.tg.token = '';
    if (b.tg.chat !== undefined) {
      if (b.tg.chat && !/^(-?\d{3,20}|@[\w]{4,64})$/.test(String(b.tg.chat))) throw httpError(400, 'TG Chat ID 格式错误');
      s.tg.chat = String(b.tg.chat);
    }
    if (b.tg.events) for (const k of Object.keys(TG_EVENTS)) if (k in b.tg.events) s.tg.events[k] = !!b.tg.events[k];
  }
  return s;
}

// ------------------------------------------------------------------ 审计日志与通知
function auditKey(ts) {
  return 'a:' + String(9999999999999 - ts).padStart(13, '0') + ':' + randHex(3); // 倒序时间，list 时最新在前
}

function logEvent(env, ctx, settings, who, kind, act, extra = {}) {
  const ts = Date.now();
  const meta = {
    t: ts, k: kind, a: String(act).slice(0, 40), ip: who.ip, cc: who.cc, ok: extra.ok !== false,
    s: String(extra.srv || '').slice(0, 40), m: String(extra.msg || '').slice(0, 160), u: kind === 'login' ? who.ua.slice(0, 80) : '',
  };
  while (enc.encode(JSON.stringify(meta)).length > 1000 && (meta.m || meta.u)) {
    if (meta.u) meta.u = meta.u.slice(0, Math.floor(meta.u.length / 2));
    else meta.m = meta.m.slice(0, Math.floor(meta.m.length / 2));
  }
  const ttl = Math.max(60, settings.auditDays * 86400);
  const work = [env.SBYG_KV.put(auditKey(ts), '', { metadata: meta, expirationTtl: ttl })];
  const ev = kind === 'login' ? (meta.ok ? 'login_ok' : 'login_fail') : kind === 'op' ? 'ops' : kind === 'panel' ? 'panel' : '';
  if (ev && extra.notify !== false) {
    const icon = meta.ok ? (kind === 'login' ? '🔑' : '🔧') : '⚠️';
    work.push(tgEvent(settings, ev, icon + ' ' + (kind === 'login' ? '面板登录' : '操作') + '：' + meta.a + (meta.s ? '\n服务器：' + meta.s : '') +
      '\n结果：' + (meta.ok ? '成功' : '失败') + (meta.m ? '（' + meta.m + '）' : '') + '\nIP：' + who.ip + (who.cc ? ' ' + who.cc : '')));
  }
  const p = Promise.all(work).catch(() => {});
  if (ctx && ctx.waitUntil) ctx.waitUntil(p);
  return p;
}

async function tgSend(settings, text) {
  const t = settings.tg;
  if (!t.token || !t.chat) return { ok: false, error: '未设置 Bot Token 或 Chat ID' };
  try {
    const r = await fetch('https://api.telegram.org/bot' + t.token + '/sendMessage', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chat_id: t.chat, text: '[' + settings.title + ']\n' + text, disable_web_page_preview: true }),
    });
    const j = await r.json().catch(() => ({}));
    return j.ok ? { ok: true } : { ok: false, error: 'Telegram 返回 HTTP ' + r.status };
  } catch (_) {
    return { ok: false, error: '无法连接 Telegram，请稍后重试' };
  }
}

function tgEvent(settings, ev, text) {
  return settings.tg.events[ev] ? tgSend(settings, text) : Promise.resolve();
}

async function listAudit(env, q) {
  const kind = q.get('kind') || '';
  const ip = q.get('ip') || '';
  const kw = (q.get('q') || '').toLowerCase();
  const from = Number(q.get('from')) || 0;
  const to = Number(q.get('to')) || Infinity;
  const limit = Math.max(1, Math.min(500, Math.floor(Number(q.get('limit')) || 100)));
  const position = auditPosition(q.get('cursor'));
  let cursor = position.cursor;
  let after = position.after;
  const items = [];
  for (let page = 0; page < 10 && items.length < limit; page++) {
    const pageCursor = cursor;
    const r = await env.SBYG_KV.list({ prefix: 'a:', cursor, limit: 1000 });
    for (let index = 0; index < r.keys.length; index++) {
      const k = r.keys[index];
      if (after && k.name <= after) continue;
      const e = k.metadata;
      if (!e || e.t > to) continue;
      if (e.t < from) return { items, cursor: null };
      if (kind && e.k !== kind) continue;
      if (ip && !String(e.ip).includes(ip)) continue;
      if (kw && !(e.a + ' ' + e.s + ' ' + e.m).toLowerCase().includes(kw)) continue;
      items.push(e);
      if (items.length >= limit) {
        const next = index + 1 < r.keys.length
          ? 'a1.' + b64url(enc.encode(JSON.stringify({ c: pageCursor || '', a: k.name })))
          : (r.list_complete ? null : r.cursor);
        return { items, cursor: next };
      }
    }
    after = '';
    cursor = r.list_complete ? undefined : r.cursor;
    if (!cursor) break;
  }
  return { items, cursor: cursor || null };
}

// 升级记录使用现有 SQLite 绑定的独立对象。事务只处理状态，网络请求在事务外执行。
const UPGRADE_PAGE = 25;
const UPGRADE_HISTORY_LIMIT = 20;
const UPGRADE_RECHECK_MS = 7 * 60000; // 5 分钟下载请求及 agent 重启核对窗口
const RELEASE_NUMBER = /^v?\d{1,4}(?:\.\d{1,4}){1,3}$/;

async function upgradeLedger(env, body) {
  const ns = env.AUTH_STATE;
  const stub = ns.get(ns.idFromName('upgrade-history-v1'));
  const res = await stub.fetch('https://state.internal/upgrade-history', { method: 'POST', body: JSON.stringify(body) });
  if (!res.ok) throw httpError(503, '升级记录暂不可用');
  const result = await res.json();
  if (result.status) throw httpError(result.status, result.error);
  return result;
}

function upgradeDispatchKeys(row) {
  return ['dispatch:server:' + row.id, 'dispatch:endpoint:' + row.endpoint];
}

async function prepareUpgradeDispatch(tx) {
  if (await tx.get('dispatch_ready')) return;
  const recent = await tx.get('recent') || [];
  const locks = new Map();
  for (const batch of recent) {
    const key = 'batch:' + batch.id;
    const header = await tx.get(key);
    if (!header) continue;
    const pages = await Promise.all(Array.from({ length: Math.ceil(header.ids.length / UPGRADE_PAGE) }, (_, i) => tx.get(key + ':' + i)));
    const rows = pages.flat();
    await tx.put(key + ':dispatch', [...new Set(rows.flatMap(upgradeDispatchKeys))]);
    let keepUntil = header.keepUntil || 0;
    for (const row of rows) for (const step of ['script', 'core']) {
      const part = row[step];
      if (!part || !['sending', 'checking', 'unknown'].includes(part.state) || !(part.sent + UPGRADE_RECHECK_MS > Date.now())) continue;
      for (const dispatchKey of upgradeDispatchKeys(row)) {
        const lock = locks.get(dispatchKey) || { generation: 1, leases: [] };
        lock.leases.push({ id: batch.id, sid: row.id, step, until: part.sent + UPGRADE_RECHECK_MS });
        locks.set(dispatchKey, lock);
      }
      keepUntil = Math.max(keepUntil, part.sent + UPGRADE_RECHECK_MS);
    }
    if (keepUntil !== header.keepUntil) await tx.put(key, { ...header, keepUntil });
  }
  for (const [dispatchKey, lock] of locks) await tx.put(dispatchKey, lock);
  await tx.put('dispatch_ready', true);
}

async function updateUpgradeLedger(tx, b) {
  await prepareUpgradeDispatch(tx);
  const key = 'batch:' + b.id;
  if (b.op === 'list' || b.op === 'create') {
    const recent = await tx.get('recent') || [];
    if (b.op === 'list') return recent;
    await tx.put(key, b.header);
    await tx.put(key + ':dispatch', [...new Set(b.rows.flatMap(upgradeDispatchKeys))]);
    for (let i = 0; i < b.rows.length; i += UPGRADE_PAGE) {
      await tx.put(key + ':' + i / UPGRADE_PAGE, b.rows.slice(i, i + UPGRADE_PAGE));
    }
    const { ids, ...summary } = b.header;
    recent.unshift({ ...summary, count: ids.length });
    if (recent.length > UPGRADE_HISTORY_LIMIT) {
      let index = recent.length - 1;
      while (index > 0) {
        const candidate = await tx.get('batch:' + recent[index].id);
        if (!candidate || !(candidate.keepUntil > Date.now())) break;
        index--;
      }
      if (index === 0) throw httpError(429, '现有升级批次正在执行，请稍后创建新批次');
      const [old] = recent.splice(index, 1);
      const prefix = 'batch:' + old.id;
      const dispatchKeys = await tx.get(prefix + ':dispatch') || [];
      const remaining = new Set((await Promise.all(recent.map(batch => tx.get('batch:' + batch.id + ':dispatch')))).flat());
      const obsolete = [prefix, prefix + ':dispatch', ...Array.from({ length: Math.ceil(old.count / UPGRADE_PAGE) }, (_, i) => prefix + ':' + i),
        ...dispatchKeys.filter(dispatchKey => !remaining.has(dispatchKey))];
      for (let i = 0; i < obsolete.length; i += 128) await tx.delete(obsolete.slice(i, i + 128));
    }
    await tx.put('recent', recent);
    return { ...summary, rows: b.rows.map(publicUpgradeRow) };
  }
  const header = await tx.get(key);
  if (!header) throw httpError(404, '找不到这批升级记录');
  const { ids, keepUntil, ...summary } = header;
  if (b.op === 'detail') {
    const pages = await Promise.all(Array.from({ length: Math.ceil(ids.length / UPGRADE_PAGE) }, (_, i) => tx.get(key + ':' + i)));
    return { ...summary, rows: pages.flat().map(publicUpgradeRow) };
  }
  const index = ids.indexOf(b.sid);
  if (index < 0) throw httpError(404, '该服务器不在这批升级中');
  const pageKey = key + ':' + Math.floor(index / UPGRADE_PAGE);
  const page = await tx.get(pageKey);
  const row = page[index % UPGRADE_PAGE];
  const dispatchKeys = upgradeDispatchKeys(row);
  const dispatch = await Promise.all(dispatchKeys.map(async dispatchKey => await tx.get(dispatchKey) || { generation: 0, leases: [] }));
  if (b.op === 'item') return { batch: summary, row, dispatchGenerations: dispatch.map(lock => lock.generation), dispatchObservedAt: Date.now() };
  if (!['script', 'core'].includes(b.step) || !row[b.step]) throw httpError(400, '升级步骤无效');
  if (b.op === 'observe') {
    if (row[b.step].rev === b.rev && row[b.step].state !== 'done') {
      Object.assign(row[b.step], b.observation);
      await tx.put(pageKey, page);
    }
    return publicUpgradeRow(row);
  }
  if (b.op !== 'update') throw httpError(400, '升级操作无效');
  if (row[b.step].rev !== b.rev) throw httpError(409, '该步骤状态已变更，请重新核对');
  if (b.change.state === 'sending') {
    if (dispatch.some((lock, index) => lock.generation !== b.dispatchGenerations?.[index])) throw httpError(409, '其他升级操作已改变该服务器，请重新核对当前版本');
    if (dispatch.some(lock => lock.leases.some(lease => lease.until > Date.now()))) throw httpError(409, '该服务器的前一次升级仍可能在执行，请稍后核对版本');
    if (dispatch.some(lock => lock.leases.some(lease => lease.until > b.dispatchObservedAt))) throw httpError(409, '前次升级的等待窗口已变化，请重新核对当前版本');
    for (const [index, lock] of dispatch.entries()) {
      lock.generation++;
      lock.leases = [{ id: b.id, sid: b.sid, step: b.step, until: b.change.sent + UPGRADE_RECHECK_MS }];
      await tx.put(dispatchKeys[index], lock);
    }
  } else if (['done', 'failed', 'rollback'].includes(b.change.state)) {
    for (const [index, lock] of dispatch.entries()) {
      const remaining = lock.leases.filter(lease => lease.id !== b.id || lease.sid !== b.sid || lease.step !== b.step);
      if (remaining.length !== lock.leases.length) lock.generation++;
      lock.leases = remaining;
      if (lock.generation) await tx.put(dispatchKeys[index], lock);
    }
  }
  row[b.step] = { ...row[b.step], ...b.change, rev: b.rev + 1 };
  if (b.change.state === 'sending') await tx.put(key, { ...header, keepUntil: b.change.sent + UPGRADE_RECHECK_MS });
  await tx.put(pageKey, page);
  return publicUpgradeRow(row);
}

function publicUpgradeRow({ endpoint, ...row }) { return row; }

async function upgradeEndpoint(srv) {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(JSON.stringify([srv.host, srv.port, srv.path || '/api'])))));
}

async function createUpgradeBatch(env, input) {
  if (!input || !['script', 'both', 'core', 'corepre', 'corever'].includes(input.kind) ||
      !Array.isArray(input.ids) || !input.ids.length || input.ids.length > 200) throw httpError(400, '升级计划无效');
  const script = ['script', 'both'].includes(input.kind);
  const core = input.kind !== 'script';
  if (script && ![input.script, input.agent].every(v => typeof v === 'string' && RELEASE_NUMBER.test(v))) {
    throw httpError(400, '请重新检查目标版本');
  }
  if (core && !coreVersionAllowed(input.core)) throw httpError(400, '内核版本格式错误');
  const servers = new Map((await getServers(env, false)).map(s => [s.id, s]));
  const ids = [...new Set(input.ids)];
  const rows = await Promise.all(ids.map(async id => {
    const s = servers.get(id);
    if (!s) throw httpError(400, '升级计划中有已删除的服务器');
    const row = { id, name: s.name, endpoint: await upgradeEndpoint(s) };
    if (script) row.script = { state: 'pending', rev: 0 };
    if (core) row.core = { state: 'pending', rev: 0 };
    return row;
  }));
  const id = crypto.randomUUID();
  const header = { id, created: Date.now(), kind: input.kind, script: script ? input.script : '',
    agent: script ? input.agent : '', core: core ? input.core : '', ids };
  return upgradeLedger(env, { op: 'create', id, rows, header });
}

function upgradeReached(batch, step, part, status) {
  if (step === 'core') {
    if (!CORE_RE.test(status.version || '')) throw httpError(409, '无法核对 VPS 的内核版本');
    const cmp = cmpKey(coreKey(status.version), coreKey(batch.core));
    return !!status.active && (cmp === 0 || (batch.kind !== 'corever' && cmp > 0));
  }
  const installed = [status.script_version, status.agent];
  if (!installed.every(v => typeof v === 'string' && RELEASE_NUMBER.test(v))) throw httpError(409, '无法核对 VPS 的脚本或 agent 版本');
  const targets = [part.targetScript || batch.script, part.targetAgent || batch.agent];
  const numbers = v => v.replace(/^v/, '').split('.').map(Number);
  return installed.every((v, i) => cmpKey(numbers(v), numbers(targets[i])) >= 0);
}

export async function recordedUpgrade(env, id, sid, body, note, remote = callAgent) {
  const { step, mode } = body || {};
  if (!['script', 'core'].includes(step) || !['run', 'check', 'retry'].includes(mode)) throw httpError(400, '升级操作无效');
  const { batch, row, dispatchGenerations, dispatchObservedAt } = await upgradeLedger(env, { op: 'item', id, sid });
  const part = row[step];
  if (!part) throw httpError(400, '该组件不在升级计划中');
  if (part.state === 'done') return publicUpgradeRow(row);
  if (step === 'core' && mode !== 'check' && !coreVersionAllowed(batch.core)) {
    throw httpError(409, '升级计划中的内核版本格式错误，请重新创建计划');
  }
  if (step === 'core' && row.script && row.script.state !== 'done' && mode !== 'check') throw httpError(409, '请先核对脚本与 agent 的升级结果');
  const srv = await getServer(env, sid);
  if (row.endpoint !== await upgradeEndpoint(srv)) throw httpError(409, '服务器对接地址已变更，请创建新的升级计划');
  const save = (rev, change) => upgradeLedger(env, { op: 'update', id, sid, step, rev, change });
  const live = await remote(srv, 'status', {}, 15000);
  const reached = upgradeReached(batch, step, part, live);
  const observation = { checked: Date.now(), installed: step === 'core' ? live.version : live.script_version + ' / ' + live.agent };
  if (reached) return save(part.rev, { state: 'done', ...observation, hint: '' });
  if (mode === 'check') return upgradeLedger(env, { op: 'observe', id, sid, step, rev: part.rev, observation });
  if (mode === 'run' && part.state !== 'pending') throw httpError(409, '已发出此步骤，请先核对记录');
  if (['sending', 'checking', 'unknown'].includes(part.state) && Date.now() - part.sent < UPGRADE_RECHECK_MS) {
    throw httpError(409, '前一次升级仍可能在执行，请稍后核对版本');
  }
  if (step === 'core' && !live.active && upgradeReached(batch, step, part, { ...live, active: true })) {
    throw httpError(409, '已安装目标或较新内核，但服务未运行，请先在 VPS 检查服务');
  }
  if (!Array.isArray(live.api?.perms) || !live.api.perms.includes('upgrade')) throw httpError(403, '权限不足，请在 VPS 的 sb → 19 中检查升级权限');
  // 多个网页同时请求同一步骤时，只有成功登记本次发送的一方能调用升级 API。
  const claimed = await upgradeLedger(env, { op: 'update', id, sid, step, rev: part.rev, dispatchGenerations, dispatchObservedAt,
    change: { state: 'sending', sent: Date.now(), ...observation, hint: '' } });
  const rev = claimed[step].rev;
  const action = step === 'core' ? 'coreupgrade' : 'upgrade';
  let change;
  let authenticated = false;
  try {
    const result = await remote(srv, action, step === 'core' ? { version: batch.core } : {}, 300000, undefined,
      event => { if (event === 'authenticated') authenticated = true; });
    if (step === 'core') change = { state: result.active && result.to === batch.core ? 'done' : 'checking',
      installed: CORE_RE.test(result.to || '') ? result.to : observation.installed, checked: Date.now() };
    else {
      change = { state: 'checking' };
      if (RELEASE_NUMBER.test(result.to?.agent || '') && RELEASE_NUMBER.test(result.to?.script || '')) {
        change.targetAgent = result.to.agent;
        change.targetScript = result.to.script;
      }
    }
    note('op', ACTION_NAMES[action], { srv: srv.name, ok: true, msg: '升级批次 ' + id });
  } catch (error) {
    const rolledBack = authenticated && /已恢复为|已回滚/.test(error.message) && !/回滚失败|恢复.*失败，备份/.test(error.message);
    change = { state: rolledBack ? 'rollback' : authenticated ? 'failed' : 'unknown' };
    if (authenticated) {
      if (/权限不足/.test(error.message)) change.hint = '请核对 VPS 的升级权限';
      else if (/下载|HTTP 4|HTTP 5/.test(error.message)) change.hint = '请检查 VPS 到下载源的连接';
      else if (/配置|校验/.test(error.message)) change.hint = '请在 VPS 检查活动配置与目标内核是否兼容';
      else change.hint = '请在 VPS 查看服务日志';
    }
    note('op', ACTION_NAMES[action], { srv: srv.name, ok: false, msg: '升级批次 ' + id + ' · ' + change.state });
  }
  try { return await save(rev, change); }
  catch (e) {
    if (e.status !== 409) throw e;
    // 并发的只读版本核对可能已确认完成，晚到的响应应沿用最新记录。
    return publicUpgradeRow((await upgradeLedger(env, { op: 'item', id, sid })).row);
  }
}

function auditPosition(value) {
  if (!value || !value.startsWith('a1.')) return { cursor: value || undefined, after: '' };
  try {
    if (value.length > 8192) throw new Error();
    const position = JSON.parse(dec.decode(b64urlDecode(value.slice(3))));
    if (typeof position.c !== 'string' || typeof position.a !== 'string' || !position.a.startsWith('a:')) throw new Error();
    return { cursor: position.c || undefined, after: position.a };
  } catch (_) {
    throw httpError(400, '审计分页游标无效，请重新查询');
  }
}

async function purgeAudit(env, b) {
  const from = Number(b.from) || 0;
  const to = Number(b.to) || 0;
  if (!to || to <= from) throw httpError(400, '请指定有效的时间范围');
  let cursor;
  let deleted = 0;
  for (let page = 0; page < 20; page++) {
    const r = await env.SBYG_KV.list({ prefix: 'a:', cursor, limit: 1000 });
    const dels = r.keys.filter((k) => k.metadata && k.metadata.t >= from && k.metadata.t < to).map((k) => k.name);
    for (let i = 0; i < dels.length; i += 50) await Promise.all(dels.slice(i, i + 50).map((n) => env.SBYG_KV.delete(n)));
    deleted += dels.length;
    if (r.list_complete) break;
    cursor = r.cursor;
  }
  return { deleted };
}

// ------------------------------------------------------------------ 登录、会话与二次验证
let SESSION_KEY_CACHE = null;
async function sessionKey(env) {
  // 同一 isolate 内复用（ADMIN_PASSWORD 改变后自动重新生成）。
  // 用 PBKDF2 加盐派生：即使会话 Cookie 泄露，也无法用一次快速哈希离线暴力破解管理员密码
  if (!SESSION_KEY_CACHE || SESSION_KEY_CACHE.src !== env.ADMIN_PASSWORD) {
    const base = await crypto.subtle.importKey('raw', enc.encode(String(env.ADMIN_PASSWORD)), 'PBKDF2', false, ['deriveBits']);
    const raw = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('sbyg-session-v2'), iterations: 100000 }, base, 256);
    SESSION_KEY_CACHE = { src: env.ADMIN_PASSWORD, key: await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']) };
  }
  return SESSION_KEY_CACHE.key;
}

// 失败计数按来源计：IPv6 按 /64 合并（攻击者可在整个 /64 内任意换地址）
function failKeyOf(ip) {
  const a = ip.includes(':') ? parseIp(ip) : null;
  return a && a.bits === 128 ? 'fail:' + (a.v >> 64n).toString(16) + '/64' : 'fail:' + ip;
}

// 所有校验密码/二次验证码的入口共用同一个失败计数：持有有效会话的人也不能无限次猜测
async function guardedCheck(env, who, check) {
  return (await authState(env, { op: 'verify', key: failKeyOf(who.ip), passwordCheck: !check.totp, ...check })).ok;
}

async function authState(env, body) {
  if (!env.AUTH_STATE) throw httpError(503, '缺少 AUTH_STATE 安全状态绑定，请使用仓库 wrangler.toml 重新部署');
  const stub = env.AUTH_STATE.get(env.AUTH_STATE.idFromName('admin'));
  const response = await stub.fetch('https://auth.internal/', { method: 'POST', body: JSON.stringify(body) });
  if (!response.ok) throw httpError(503, '安全状态服务不可用');
  const result = await response.json();
  if (result.status) throw httpError(result.status, result.error);
  return result;
}

async function confirmImport(env, body) {
  const stub = env.AUTH_STATE.get(env.AUTH_STATE.idFromName('import-confirm-v1'));
  const response = await stub.fetch('https://state.internal/import-confirm', { method: 'POST', body: JSON.stringify(body) });
  if (!response.ok) throw httpError(503, '导入确认服务暂不可用，请重新预览差异');
  const result = await response.json();
  if (result.status) throw httpError(result.status, result.error);
  return result;
}

const IMPORT_PREVIEW_LIFETIME = 86400000;

async function applyImport(env, storage, body) {
  const selection = Array.isArray(body.selected) ? [...new Set(body.selected.map(String))].sort() : null;
  const requestHash = b64url(await crypto.subtle.sign('HMAC', await sessionKey(env), enc.encode(JSON.stringify([body.data, selection]))));
  if (typeof body.previewHash !== 'string' || !/^[a-f0-9]{32}\.[A-Za-z0-9_-]{43}$/.test(body.previewHash)) throw httpError(409, '预览凭据无效，请重新预览差异');
  const now = Date.now();
  const issued = parseInt(body.previewHash.slice(0, 12), 16);
  if (issued < now - IMPORT_PREVIEW_LIFETIME || issued > now + 30000) throw httpError(409, '导入预览已失效，请重新预览差异');
  const key = 'confirmation:' + body.previewHash;
  const previous = await storage.get(key);
  if (previous) {
    if (previous.requestHash !== requestHash) throw httpError(409, '导入内容或选择已变化，请重新预览后确认');
    if (previous.state === 'done') return { ...previous.result, replayed: true };
    throw httpError(409, '此前导入可能部分生效，请重新预览当前差异后继续导入');
  }
  const plan = await planImport(env, body, body.previewHash.slice(0, 32));
  if (body.previewHash !== plan.view.previewHash) throw httpError(409, '配置或导入选择已变化，请重新预览后确认');
  const expiredBefore = 'confirmation:' + (now - IMPORT_PREVIEW_LIFETIME).toString(16).padStart(12, '0');
  const prior = await storage.list({ prefix: 'confirmation:', limit: 32 });
  const expired = [...prior.keys()].filter(k => k < expiredBefore);
  if (expired.length) await storage.delete(expired);
  const result = { added: plan.view.added, updated: plan.view.updated, subs: plan.view.subs, skipped: plan.view.skipped };
  const record = { requestHash, result, state: 'applying', phase: 'prepared', created: Date.now() };
  await storage.put(key, record);
  try {
    const [currentServers, currentSubs] = await Promise.all([env.SBYG_KV.get('servers'), env.SBYG_KV.get('subs')]);
    if (currentServers !== plan.rawServers || currentSubs !== plan.rawSubs) throw httpError(409, '配置已变化，此次确认未写入配置，请重新预览差异');
    if (result.added || result.updated) {
      await putServers(env, plan.servers);
      record.phase = 'servers';
      await storage.put(key, record);
    }
    if (result.subs) {
      if (await env.SBYG_KV.get('subs') !== plan.rawSubs) throw httpError(409, (record.phase === 'servers' ? '服务器配置已写入，' : '') + '订阅配置已变化，已保留最新订阅，请重新预览差异');
      await env.SBYG_KV.put('subs', JSON.stringify(plan.subs));
      record.phase = 'subs';
    }
    record.state = 'done';
    await storage.put(key, record);
    return result;
  } catch (error) {
    record.state = 'partial';
    await storage.put(key, record);
    if (error && error.status === 409) throw error;
    throw httpError(409, record.phase === 'servers'
      ? '服务器配置已写入，后续导入未完成，请重新预览当前差异后继续导入'
      : '导入写入未完成，结果可能部分生效，请重新预览当前差异后继续导入');
  }
}

// 单例权威安全状态，KV 仅用于首次迁移。
export class AuthState {
  constructor(state, env) { this.state = state; this.env = env; }

  async fetch(request) {
    try {
      const body = await request.json();
      if (new URL(request.url).pathname === '/upgrade-history') {
        const result = await this.state.blockConcurrencyWhile(() => this.state.storage.transaction((tx) => updateUpgradeLedger(tx, body)));
        return json(result);
      }
      if (new URL(request.url).pathname === '/import-confirm') {
        return await this.state.blockConcurrencyWhile(async () => {
          try { return json(await applyImport(this.env, this.state.storage, body)); }
          catch (e) { return json({ status: e.status || 503, error: e.status ? e.message : '导入状态暂不可用，请重新预览差异' }); }
        });
      }
      return await this.state.blockConcurrencyWhile(async () => {
        let existing = await this.state.storage.get('auth');
        if (!existing) {
          const rawSettings = await this.env.SBYG_KV.get('settings');
          let settings;
          try {
            settings = rawSettings === null ? {} : JSON.parse(rawSettings);
            if (!settings || typeof settings !== 'object' || Array.isArray(settings)) throw new Error();
          } catch (_) {
            return json({ status: 503, error: '旧安全配置损坏，请恢复 KV settings 后重新访问' });
          }
          const secret = (await this.env.SBYG_KV.get('totp_secret')) || '';
          if (settings.totp && !secret) {
            return json({ status: 503, error: '旧配置已开启二次验证但密钥缺失，请恢复 KV totp_secret 后重新访问' });
          }
          await this.state.storage.put('auth', {
            totp: !!settings.totp || !!secret, secret,
            pending: '', pendingUntil: 0, used: Number(await this.env.SBYG_KV.get('totp_used')) || 0,
            version: (await this.env.SBYG_KV.get('sessver')) || '0',
            legacyUntil: Date.now() + 900000,
          });
          existing = await this.state.storage.get('auth');
        }
        let legacyFails = 0;
        if (body.key && Date.now() < existing.legacyUntil && !(await this.state.storage.get(body.key))) {
          legacyFails = Number(await this.env.SBYG_KV.get(body.key)) || 0;
        }
        try {
          const result = await this.state.storage.transaction(async (tx) => {
            const auth = await tx.get('auth');
            const out = await this.perform(tx, auth, body, legacyFails);
            if (!['status', 'problem'].includes(body.op)) await tx.put('auth', auth);
            return out;
          });
          return json(result);
        } catch (e) {
          return json({ status: e.status || 503, error: e.status ? e.message : '安全状态服务不可用' });
        }
      });
    } catch (e) {
      return json({ status: e.status || 503, error: e.status ? e.message : '安全状态服务不可用' });
    }
  }

  async perform(tx, auth, body, legacyFails) {
    const now = Date.now();
    if (body.op === 'status') return { totp: auth.totp, version: auth.version };
    if (body.op === 'logout-all') {
      auth.version = String(BigInt(auth.version) + 1n);
      return { ok: true };
    }
    if (body.op === 'migrate') {
      auth.secret = await encSecret(this.env, auth.secret);
      auth.pending = await encSecret(this.env, auth.pending);
      return { ok: true };
    }
    if (body.op === 'problem') {
      if (auth.totp && !auth.secret) return { error: '旧配置已开启二次验证但密钥缺失，请恢复原 TOTP 密钥后重新迁移安全状态' };
      try {
        await decSecret(this.env, auth.secret);
        return { error: '' };
      } catch (e) {
        return { error: e.message };
      }
    }
    if (body.op === 'setup') {
      if (auth.totp) throw httpError(409, '二次验证已开启，请先验证身份并关闭现有配置');
      const secret = b32encode(crypto.getRandomValues(new Uint8Array(20)));
      auth.pending = await encSecret(this.env, secret);
      auth.pendingUntil = now + 600000;
      return { secret };
    }
    if (!['login', 'verify', 'enable', 'disable'].includes(body.op)) throw httpError(400, '不支持的安全操作');
    if (body.op === 'enable' && auth.totp) throw httpError(409, '二次验证已开启');
    if (!body.key || !body.key.startsWith('fail:')) throw httpError(400, '缺少验证来源');
    const stored = await tx.get(body.key);
    const failures = stored ? (stored.until > now ? stored.count : 0) : legacyFails;
    if (failures >= LOGIN_MAX_FAIL) throw httpError(429, '失败次数过多，请15分钟后再试');
    const passwordNeeded = ['login', 'enable', 'disable'].includes(body.op) || !!body.passwordCheck;
    const passwordGood = !passwordNeeded || await passwordOk(this.env, body.password);
    let ok = passwordGood;
    if (ok && body.op === 'login' && auth.totp && !body.code) return { ok: false, needTotp: true };
    const totpNeeded = body.op === 'enable' || body.op === 'disable' || !!body.totp || (body.op === 'login' && auth.totp);
    if (ok && totpNeeded) {
      const pending = body.op === 'enable';
      const raw = pending ? (auth.pendingUntil > now ? auth.pending : '') : (auth.totp ? auth.secret : '');
      const secret = raw ? await decSecret(this.env, raw) : '';
      const counter = secret ? await totpCounter(secret, String(body.code || '')) : null;
      ok = counter !== null && (pending || counter > auth.used);
      if (ok) auth.used = counter;
    }
    if (!stored || !ok) {
      const until = now + 900000;
      await tx.put(body.key, { count: failures + (ok ? 0 : 1), until });
      const cleanup = await tx.get('fail_cleanup');
      if (cleanup) {
        cleanup.next = cleanup.next ? Math.min(cleanup.next, until) : until;
        await tx.put('fail_cleanup', cleanup);
      }
      if (!(await this.state.storage.getAlarm())) await this.state.storage.setAlarm(now + 900000);
    }
    if (!ok) return { ok: false, error: passwordGood ? '二次验证码错误或已使用' : '密码错误' };
    if (body.op === 'enable') {
      auth.secret = auth.pending;
      auth.pending = '';
      auth.pendingUntil = 0;
      auth.totp = true;
    }
    if (body.op === 'disable') {
      auth.secret = '';
      auth.pending = '';
      auth.pendingUntil = 0;
      auth.used = 0;
      auth.totp = false;
    }
    return { ok: true, version: auth.version };
  }

  async alarm() {
    await this.state.blockConcurrencyWhile(async () => {
      const now = Date.now();
      const progress = await this.state.storage.get('fail_cleanup') || { after: '', next: 0 };
      const entries = await this.state.storage.list({ prefix: 'fail:', startAfter: progress.after, limit: 128 });
      const expired = [];
      for (const [key, value] of entries) {
        if (value.until <= now) expired.push(key);
        else progress.next = progress.next ? Math.min(progress.next, value.until) : value.until;
        progress.after = key;
      }
      if (expired.length) await this.state.storage.delete(expired);
      if (entries.size === 128) {
        await this.state.storage.put('fail_cleanup', progress);
        await this.state.storage.setAlarm(now + 1000);
      } else {
        await this.state.storage.delete('fail_cleanup');
        if (progress.next) await this.state.storage.setAlarm(Math.max(now + 1000, progress.next));
      }
    });
  }
}

async function passwordOk(env, password) {
  const key = await sessionKey(env);
  // 两边都做 HMAC 再比较，避免时序侧信道
  const a = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode('pw:' + String(password || ''))));
  const b = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode('pw:' + env.ADMIN_PASSWORD)));
  return timingSafeEqual(a, b);
}

async function login(request, env, ctx, who, settings) {
  const note = (ok, msg) => logEvent(env, ctx, settings, who, 'login', ok ? '登录成功' : '登录失败', { ok, msg });
  if (settings.loginAllow.length && !settings.loginAllow.some((c) => ipInCidr(who.ip, c))) {
    note(false, 'IP不在登录白名单');
    throw httpError(403, '当前IP不允许登录');
  }
  const body = (await readJson(request, 16 * 1024)) || {};
  const result = await authState(env, { op: 'login', key: failKeyOf(who.ip), password: body.password, code: body.code });
  if (result.needTotp) return json({ ok: false, needTotp: true, error: '请输入二次验证码' }, 401);
  if (!result.ok) { note(false, result.error); throw httpError(401, result.error); }
  const ver = result.version;
  const ttl = settings.sessionHours * 3600;
  const exp = Math.floor(Date.now() / 1000) + ttl;
  const sig = b64url(await crypto.subtle.sign('HMAC', await sessionKey(env), enc.encode('sess:' + exp + ':' + ver)));
  note(true, '');
  return json({ ok: true }, 200, { 'set-cookie': COOKIE + '=' + exp + '.' + ver + '.' + sig + '; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=' + ttl });
}

async function checkSession(request, env, auth) {
  const m = (request.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + COOKIE + '=(\\d+)\\.(\\d+)\\.([A-Za-z0-9_-]{43})(?=\\s*(?:;|$))'));
  if (!m || parseInt(m[1], 10) < Date.now() / 1000) return false;
  if (m[2] !== auth.version) return false;
  let sig;
  try {
    sig = b64urlDecode(m[3]);
  } catch (_) {
    return false;
  }
  if (b64url(sig) !== m[3]) return false; // 只接受规范编码，避免同一签名存在多种写法
  return crypto.subtle.verify('HMAC', await sessionKey(env), sig, enc.encode('sess:' + m[1] + ':' + m[2]));
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a[i] ^ b[i];
  return r === 0;
}

async function requireTotp(env, settings, code, what, note, who) {
  // 审计日志等敏感数据的删除：必须已开启二次验证且本次提供正确验证码
  if (!settings.totp) throw httpError(403, what + '需要二次验证，请先在「设置 → 安全与审计」中开启二次验证');
  const good = await guardedCheck(env, who, { totp: true, code: String(code || '') });
  if (!good) {
    if (note) note('panel', what, { ok: false, msg: '二次验证码错误' });
    throw httpError(403, '二次验证码错误');
  }
}

async function totpRoute(op, request, env, settings, note, who) {
  const body = (await readJson(request)) || {};
  if (op === 'setup') {
    const { secret } = await authState(env, { op: 'setup' });
    const label = encodeURIComponent(settings.title);
    return json({ ok: true, secret, uri: 'otpauth://totp/' + label + ':admin?secret=' + secret + '&issuer=' + label });
  }
  if (op === 'enable' || op === 'disable') {
    const result = await authState(env, { op, key: failKeyOf(who.ip), password: body.password, code: String(body.code || '') });
    const act = op === 'enable' ? '开启二次验证' : '关闭二次验证';
    if (!result.ok) {
      note('panel', act, { ok: false, msg: '密码或验证码错误' });
      throw httpError(403, '密码或验证码错误');
    }
    await putSettings(env, { ...settings, totp: op === 'enable' });
    note('panel', act, { ok: true });
    return json({ ok: true });
  }
  throw httpError(404, 'not found');
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function b32encode(u8) {
  let bits = 0, val = 0, out = '';
  for (const b of u8) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function b32decode(s) {
  const out = [];
  let bits = 0, val = 0;
  for (const c of s.replace(/=+$/, '').toUpperCase()) {
    const i = B32.indexOf(c);
    if (i < 0) continue;
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}

export async function totpCode(secret, counter) {
  const key = await crypto.subtle.importKey('raw', b32decode(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = c & 255; c = Math.floor(c / 256); }
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const o = h[19] & 15;
  const code = (((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1000000;
  return String(code).padStart(6, '0');
}

// 返回匹配的时间片，由 AuthState 事务原子检查并记录使用状态。
async function totpCounter(secret, code) {
  if (!/^\d{6}$/.test(code)) return null;
  const c = Math.floor(Date.now() / 30000);
  for (const d of [-1, 0, 1]) if ((await totpCode(secret, c + d)) === code) return c + d;
  return null;
}

// ------------------------------------------------------------------ IP / CIDR
function parseIp(ip) {
  ip = String(ip || '').trim();
  const m4 = ip.match(/^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i);
  if (m4) {
    const parts = m4.slice(1).map(Number);
    if (parts.some((x) => x > 255)) return null;
    return { bits: 32, v: parts.reduce((a, x) => (a << 8n) | BigInt(x), 0n) };
  }
  if (!ip.includes(':') || !/^[0-9a-f:]+$/i.test(ip)) return null;
  const halves = ip.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0 || (halves.length === 1 && head.length !== 8)) return null;
  if (halves.length === 2 && fill === 0) return null;
  const groups = head.concat(new Array(fill).fill('0'), tail);
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  const v = groups.reduce((a, g) => (a << 16n) | BigInt(parseInt(g, 16)), 0n);
  if ((v >> 32n) === 0xffffn) return { bits: 32, v: v & 0xffffffffn };
  return { bits: 128, v };
}

function parseCidr(c) {
  const parts = String(c).split('/');
  const [net, len] = parts;
  if (parts.length > 2 || (len !== undefined && !/^\d{1,3}$/.test(len))) return null;
  const n = parseIp(net);
  if (!n) return null;
  let l = len === undefined ? n.bits : Number(len);
  if (n.bits === 32 && net.includes(':') && l >= 96 && l <= 128) l -= 96;
  if (l > n.bits) return null;
  return { ...n, len: l };
}

export function ipInCidr(ip, cidr) {
  const a = parseIp(ip);
  const n = parseCidr(cidr);
  if (!a || !n || a.bits !== n.bits) return false;
  const shift = BigInt(n.bits - n.len);
  return a.v >> shift === n.v >> shift;
}

// ------------------------------------------------------------------ 服务器列表（KV）
// decrypt=false：只需名称/地址/分组等字段时（列表、分组、订阅缓存命中）不解密 Token，避免每个请求解密全部服务器
async function getServers(env, decrypt = true) {
  const list = await kvJson(env, 'servers', []);
  if (decrypt) for (const s of list) await openToken(env, s);
  return list;
}

// 单台解密失败只影响该服务器（连接时报出原因），列表与面板其余功能照常可用
async function openToken(env, s) {
  if (s._open) return s;
  try { s.token = await decSecret(env, s.token); } catch (e) { s._enc = s.token; s.token = ''; s.tokenError = e.message; }
  Object.defineProperty(s, '_open', { value: true }); // 不可枚举：不会写入 KV 或导出
  return s;
}

// 按 ID 取一台服务器，只解密这一台（面板刷新时每台服务器各一个请求，原先每个请求都要解密全部服务器）
async function getServer(env, id) {
  const srv = (await getServers(env, false)).find((s) => s.id === id);
  if (!srv) throw httpError(404, '服务器不存在');
  return openToken(env, srv);
}

async function putServers(env, list) {
  const out = [];
  for (const s of list) {
    const { _enc, tokenError, ...rest } = s;
    // 无法解密且未重新填写 Token 的服务器，原样保留密文，恢复 DATA_KEY 后即可继续使用
    out.push({ ...rest, token: _enc && !s.token ? _enc : await encSecret(env, s.token) });
  }
  await env.SBYG_KV.put('servers', JSON.stringify(out));
}

async function putSettings(env, settings) {
  const { _tgEnc, _secretErr, ...rest } = settings;
  const out = JSON.parse(JSON.stringify(rest));
  out.tg.token = _tgEnc && !out.tg.token ? _tgEnc : await encSecret(env, out.tg.token);
  await env.SBYG_KV.put('settings', JSON.stringify(out));
}

// 加密数据无法解密时的提示（显示在面板顶部），不含任何密文
async function secretProblem(env, settings) {
  const authProblem = (await authState(env, { op: 'problem' })).error;
  if (authProblem) return authProblem;
  const [raw, t] = await Promise.all([kvJson(env, 'servers', []), env.SBYG_KV.get('totp_secret')]);
  const encd = raw.filter((s) => String(s.token || '').startsWith('enc:v1:'));
  const anyEnc = encd.length || settings._tgEnc || String(settings.tg.token || '').startsWith('enc:v1:') || (t && t.startsWith('enc:v1:'));
  if (!anyEnc) return '';
  let err = settings._secretErr || '';
  // 只解密带密文的服务器，遇到第一个错误即停止（原先另读一次 KV 并解密全部服务器）
  for (const s of encd) {
    if (err) break;
    err = (await openToken(env, s)).tokenError || '';
  }
  if (!err && t && t.startsWith('enc:v1:')) { try { await decSecret(env, t); } catch (e) { err = e.message; } }
  return err;
}

// ------------------------------------------------------------------ 敏感数据加密存储（可选 DATA_KEY 机密）
// 设置 DATA_KEY 后，服务器 Token、TG Bot Token、TOTP 密钥在 KV 中以 AES-256-GCM 加密保存：
// 仅能读取 KV 的人（KV 导出、只读 API 令牌等）拿不到可用的服务器管理凭据。旧的明文数据由 Cron 自动迁移。
let DATA_KEY_CACHE = null;
async function dataKey(env) {
  if (!env.DATA_KEY) return null;
  if (!DATA_KEY_CACHE || DATA_KEY_CACHE.src !== env.DATA_KEY) {
    const raw = await crypto.subtle.digest('SHA-256', enc.encode('sbyg-data:' + env.DATA_KEY));
    DATA_KEY_CACHE = { src: env.DATA_KEY, key: await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']) };
  }
  return DATA_KEY_CACHE.key;
}

export async function encSecret(env, v) {
  const key = await dataKey(env);
  if (!key || !v || String(v).startsWith('enc:v1:')) return v;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(String(v))));
  return 'enc:v1:' + b64(iv) + ':' + b64(ct);
}

export async function decSecret(env, v) {
  if (typeof v !== 'string' || !v.startsWith('enc:v1:')) return v;
  const key = await dataKey(env);
  if (!key) throw httpError(500, '数据已加密保存，但未设置 DATA_KEY 机密（或已被修改），无法解密');
  const [, , iv, ct] = v.split(':');
  try {
    return dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(iv) }, key, b64decode(ct)));
  } catch (_) {
    throw httpError(500, 'DATA_KEY 与加密数据不匹配，无法解密（请恢复原来的 DATA_KEY）');
  }
}

async function migrateSecrets(env) {
  if (!env.DATA_KEY) return;
  await authState(env, { op: 'migrate' });
  const raw = await kvJson(env, 'servers', []);
  if (raw.some((s) => s.token && !String(s.token).startsWith('enc:v1:'))) await putServers(env, await getServers(env));
  const st = await kvJson(env, 'settings', null);
  if (st && st.tg && st.tg.token && !String(st.tg.token).startsWith('enc:v1:')) await putSettings(env, await getSettings(env));
  const t = await env.SBYG_KV.get('totp_secret');
  if (t && !t.startsWith('enc:v1:')) await env.SBYG_KV.put('totp_secret', await encSecret(env, t));
}

function publicServer(s) {
  return { id: s.id, name: s.name, host: s.host, port: s.port, path: s.path, group: s.group || '', note: s.note || '', cycle: s.cycle || { mode: 'off' } };
}

function validCycle(c) {
  if (!c || !c.mode || c.mode === 'off') return { mode: 'off' };
  const mode = c.mode === 'days' ? 'days' : 'month';
  const out = {
    mode, quotaGB: num(c.quotaGB || 0, 0, 1e6, '流量配额'), alertPct: Math.round(num(c.alertPct || 90, 1, 100, '告警百分比')),
    count: ['both', 'up', 'down', 'max'].includes(c.count) ? c.count : 'both', source: c.source === 'proxy' ? 'proxy' : 'nic',
  };
  if (mode === 'month') out.day = Math.round(num(c.day || 1, 1, 31, '每月重置日'));
  else {
    out.len = Math.round(num(c.len || 30, 1, 366, '周期天数'));
    const start = String(c.start || '');
    const date = new Date(start + 'T00:00:00Z');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(start) || !Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== start) {
      throw httpError(400, '请选择有效的周期起始日期（YYYY-MM-DD）');
    }
    out.start = start;
  }
  return out;
}

// 在 Worker 和浏览器中共享时区转换。wall 用 UTC 字段表示当地日历时间。
function createZonedClock() {
  let lastZone, formatter;
  // 这些方法随函数源码发送到浏览器，保持独立于打包器生成的辅助函数。
  return {
    wall(time, zone) {
      if (typeof zone === 'number') return time + zone * 3600000;
      if (zone !== lastZone || !formatter) {
        formatter = new Intl.DateTimeFormat('en', {
          timeZone: zone, calendar: 'gregory', numberingSystem: 'latn', hourCycle: 'h23',
          year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
        });
        lastZone = zone;
      }
      const p = Object.fromEntries(formatter.formatToParts(time).map(({ type, value }) => [type, Number(value)]));
      const date = new Date(0);
      date.setUTCFullYear(p.year, p.month - 1, p.day);
      date.setUTCHours(p.hour, p.minute, p.second, ((time % 1000) + 1000) % 1000);
      return date.getTime();
    },
    instant(local, zone, strict = false) {
      if (!Number.isFinite(local)) return NaN;
      if (typeof zone === 'number') return local - zone * 3600000;
      // 取转换前后的偏移。重叠时选较早的时间，缺失的用户输入则拒绝。
      const candidates = [local - 86400000, local + 86400000].map((t) => local - (this.wall(t, zone) - t)).sort((a, b) => a - b);
      return candidates.find((t) => this.wall(t, zone) === local) ?? (strict ? NaN : candidates[1]);
    },
  };
}

const zonedClock = createZonedClock();

// 流量周期按面板时区的日历日计算。
export function cyclePeriods(cycle, nowMs, tz) {
  const local = new Date(zonedClock.wall(nowMs, tz));
  if (cycle.mode === 'month') {
    const at = (y, m) => {
      const first = new Date(Date.UTC(y, m, 1));
      const dim = new Date(Date.UTC(first.getUTCFullYear(), first.getUTCMonth() + 1, 0)).getUTCDate();
      return zonedClock.instant(Date.UTC(first.getUTCFullYear(), first.getUTCMonth(), Math.min(cycle.day, dim)), tz);
    };
    let y = local.getUTCFullYear(), mo = local.getUTCMonth();
    if (at(y, mo) > nowMs) mo -= 1;
    return { cur: [at(y, mo), at(y, mo + 1)], prev: [at(y, mo - 1), at(y, mo)] };
  }
  const s0 = Date.parse(cycle.start + 'T00:00:00Z');
  const L = cycle.len * 86400000;
  let start = s0 + Math.floor((local.getTime() - s0) / L) * L;
  const at = (t) => zonedClock.instant(t, tz);
  if (at(start) > nowMs) start -= L;
  return { cur: [at(start), at(start + L)], prev: [at(start - L), at(start)] };
}

export function cycleUsage(d, cycle) {
  const nicAvailable = !!d.nic && (Number.isFinite(d.nic.sampled) ? d.nic.sampled > 0
    : !!d.nic.since && (!d.range || d.nic.since < d.range[1]));
  const proxyAvailable = !!d.total && (!Number.isFinite(d.total.sampled) || d.total.sampled > 0);
  const useNic = cycle.source !== 'proxy' && nicAvailable;
  const available = useNic || proxyAvailable;
  const up = available ? (useNic ? d.nic.tx : d.total.up) : 0;
  const down = available ? (useNic ? d.nic.rx : d.total.down) : 0;
  const used = cycle.count === 'up' ? up : cycle.count === 'down' ? down : cycle.count === 'max' ? Math.max(up, down) : up + down;
  const since = (d.nic && d.nic.since) || '';
  const partial = !!(useNic && d.range?.[0] && since > d.range[0]);
  return { up, down, used, source: useNic ? 'nic' : 'proxy', since, partial, available };
}

async function serverCycle(srv, settings, now) {
  const c = srv.cycle;
  if (!c || c.mode === 'off') return null;
  const p = cyclePeriods(c, now, settings.tz);
  const quota = c.quotaGB * GB;
  const pack = async ([start, end], closed) => {
    // sbagent 按小时存储流量。横跨重置点的一小时计入新周期，避免两个周期重复累计。
    const queryEnd = closed ? Math.floor(end / 3600000) * 3600000 : Math.floor(now / 1000) * 1000;
    const queryStart = Math.floor(start / 3600000) * 3600;
    const d = queryEnd / 1000 > queryStart
      ? await callAgent(srv, 'traffic', { start: queryStart, end: queryEnd / 1000, group: 'day', limit: 400 }, 30000)
      : null;
    const u = d && (!Array.isArray(d.range) || d.range.length > 0)
      ? cycleUsage(d, c) : { up: 0, down: 0, used: 0, source: c.source, since: '', available: false };
    const available = u.available;
    return { range: { ...u, start, end, queryEnd, available, quota, pct: quota && available ? Math.round((u.used / quota) * 1000) / 10 : null }, days: d?.rows || [] };
  };
  const [cur, prev] = await Promise.all([pack(p.cur, false), pack(p.prev, true)]);
  return { cycle: c, tz: settings.tz, cur: cur.range, prev: prev.range, days: cur.days };
}

function validServer(s) {
  const host = String(s.host || '').trim().replace(/^\[|\]$/g, '');
  const port = typeof s.port === 'string' && /^\d+$/.test(s.port.trim()) ? Number(s.port) : s.port;
  const path = String(s.path || '/api').trim();
  if (!/^[A-Za-z0-9.:-]{1,253}$/.test(host)) throw httpError(400, '服务器地址格式错误：请填写服务器的公网IP或域名');
  // Worker 只能连接公网地址：IPv4/IPv6 或带点的域名。不带点的主机名（如 VM 名称 free-e2micro）与内网地址在公网上无法连接
  const v4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host), v6 = host.includes(':');
  const ip = v4 || v6 ? parseIp(host) : null;
  if ((v4 || v6) && !ip) throw httpError(400, '服务器 IP 地址格式错误');
  if (!globalThis.__SBYG_ALLOW_PRIVATE && !v4 && !v6 && !host.includes('.')) throw httpError(400, '服务器地址「' + host + '」是主机名，Worker 无法连接：请填写服务器的公网IP或域名（谷歌云在控制台「外部IP」一栏查看）');
  if (!globalThis.__SBYG_ALLOW_PRIVATE && v4 && !isPublicIp(host)) throw httpError(400, '「' + host + '」是内网IP，Worker 无法连接：请填写服务器的公网IP');
  if (!globalThis.__SBYG_ALLOW_PRIVATE && v6 && (ip.bits !== 128 || !isPublicIp(host))) throw httpError(400, '「' + host + '」不是公网IPv6地址');
  if (!Number.isInteger(port) || port < 1 || port > 65535 || port === 25) throw httpError(400, '端口错误');
  if (!/^\/[A-Za-z0-9/_-]{0,64}$/.test(path)) throw httpError(400, 'API路径格式错误');
  return {
    name: String(s.name || host).slice(0, 64), host, port, path,
    group: String(s.group || '').slice(0, 32), note: String(s.note || '').slice(0, 200),
  };
}

async function saveServer(env, body) {
  const list = await getServers(env);
  const v = validServer(body || {});
  if (body.cycle !== undefined) v.cycle = validCycle(body.cycle);
  const token = String(body.token || '').trim();
  if (body.id) {
    const i = list.findIndex((s) => s.id === body.id);
    if (i < 0) throw httpError(404, '服务器不存在');
    list[i] = { ...list[i], ...v, token: token || list[i].token };
  } else {
    if (token.length < 16) throw httpError(400, 'Token 不能为空');
    list.push({ id: crypto.randomUUID().slice(0, 8), ...v, token, created: Date.now() });
  }
  await putServers(env, list);
  return list.map(publicServer);
}

async function importData(env, data) {
  const arr = (Array.isArray(data) ? data : data && Array.isArray(data.servers) ? data.servers : [data]).slice(0, 200);
  const list = await getServers(env);
  const restoredIds = new Map();
  let added = 0, updated = 0;
  for (const raw of arr) {
    if (!raw || typeof raw !== 'object') continue;
    const v = validServer(raw);
    if (raw.cycle !== undefined) v.cycle = validCycle(raw.cycle);
    const token = String(raw.token || '').trim();
    if (token.length < 16) continue;
    const i = list.findIndex((s) => s.host === v.host && s.port === v.port);
    let server;
    if (i >= 0) {
      server = list[i] = { ...list[i], ...v, token };
      updated++;
    } else {
      server = { id: crypto.randomUUID().slice(0, 8), ...v, token, created: Date.now() };
      list.push(server);
      added++;
    }
    if (raw.id) restoredIds.set(String(raw.id), server.id);
  }
  await putServers(env, list);
  let subs = 0;
  if (data && Array.isArray(data.subs)) {
    const cur = await getSubs(env);
    for (const raw of data.subs.slice(0, 100)) {
      let v;
      try { v = cleanSub(raw); } catch (_) { continue; }
      const remapNode = (key) => {
        const split = key.indexOf('|');
        const old = key.slice(0, split);
        return split > 0 && old !== 'c' && restoredIds.has(old) ? restoredIds.get(old) + key.slice(split) : key;
      };
      v.servers = Array.from(new Set(v.servers.map((id) => restoredIds.get(id) || id)));
      v.names = Object.fromEntries(Object.entries(v.names).map(([key, name]) => [remapNode(key), name]));
      v.exclude = v.exclude.map(remapNode);
      const id = /^[\w-]{1,36}$/.test(String(raw.id || '')) ? String(raw.id) : crypto.randomUUID().slice(0, 8);
      if (cur.some((x) => x.id === id) || cur.length >= 100) continue;
      cur.push({ ...v, id, token: /^[a-f0-9]{32}$/.test(String(raw.token || '')) ? raw.token : randHex(16), created: Number(raw.created) || Date.now(), rotated: Date.now() });
      subs++;
    }
    await env.SBYG_KV.put('subs', JSON.stringify(cur));
  }
  return { added, updated, subs };
}

function importChanges(before, after, fields) {
  return fields.flatMap(([key, field]) => {
    const previous = before && before[key];
    const next = after[key];
    if (JSON.stringify(previous) === JSON.stringify(next)) return [];
    if (key === 'token') return [{ field, before: before && before.tokenError ? '无法解密，原值无法核对' : before ? '已设置' : '未设置', after: before && before.tokenError ? '使用备份 Token 替换' : '已变化' }];
    const display = (value) => value === undefined || value === null || value === '' ? '—' : typeof value === 'object' ? JSON.stringify(value) : String(value);
    return [{ field, before: display(previous), after: display(next) }];
  });
}

async function planImport(env, body, previewId = Date.now().toString(16).padStart(12, '0') + randHex(10)) {
  const data = body.data;
  const input = Array.isArray(data) ? data : data && Array.isArray(data.servers) ? data.servers : [data];
  const incomingSubs = data && Array.isArray(data.subs) ? data.subs : [];
  const [rawServers, rawSubs] = await Promise.all([env.SBYG_KV.get('servers'), env.SBYG_KV.get('subs')]);
  const servers = JSON.parse(rawServers || '[]');
  const subs = JSON.parse(rawSubs || '[]');
  for (const server of servers) await openToken(env, server);
  const chosen = Array.isArray(body.selected) ? new Set(body.selected.map(String)) : null;
  const selected = [];
  const items = [];
  const restoredIds = new Map();
  const seenServers = new Set();
  const fields = [['name', '名称'], ['host', '地址'], ['port', '端口'], ['path', 'API 路径'], ['group', '分组'], ['note', '备注'], ['cycle', '流量周期'], ['token', 'Token']];
  for (const [index, raw] of input.slice(0, 200).entries()) {
    const key = 'server:' + index;
    const item = { key, kind: 'server', name: raw && typeof raw.name === 'string' ? raw.name.slice(0, 64) : '服务器 ' + (index + 1), action: 'skip', reason: '', changes: [], canSelect: false, selected: !chosen || chosen.has(key) };
    if (item.selected) selected.push(key);
    items.push(item);
    let value;
    try {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error();
      value = validServer(raw);
      if (raw.cycle !== undefined) value.cycle = validCycle(raw.cycle);
    } catch (_) { item.reason = '服务器参数无效'; continue; }
    const token = String(raw.token || '').trim();
    if (token.length < 16) { item.reason = 'Token 缺失或长度不足'; continue; }
    const endpoint = value.host + ':' + value.port;
    if (seenServers.has(endpoint)) { item.reason = '备份中地址与端口重复'; continue; }
    seenServers.add(endpoint);
    const existing = servers.findIndex((s) => s.host === value.host && s.port === value.port);
    const previous = existing >= 0 ? servers[existing] : null;
    const next = previous ? { ...previous, ...value, token } : { id: crypto.randomUUID().slice(0, 8), ...value, token, created: Date.now() };
    item.changes = importChanges(previous, next, fields);
    item.canSelect = true;
    if (previous && raw.id) restoredIds.set(String(raw.id), previous.id);
    if (!item.selected) { item.reason = '保留当前配置'; continue; }
    if (!item.changes.length) { item.reason = '配置相同'; continue; }
    item.action = previous ? 'update' : 'add';
    if (previous) servers[existing] = next;
    else servers.push(next);
    if (raw.id) restoredIds.set(String(raw.id), next.id);
  }
  if (input.length > 200) items.push({ key: 'server:limit', kind: 'server', name: '其余 ' + (input.length - 200) + ' 台服务器', action: 'skip', reason: '单次最多导入 200 台服务器', changes: [], canSelect: false });
  const serverIds = new Set(servers.map((s) => s.id));
  for (const [index, raw] of incomingSubs.slice(0, 100).entries()) {
    const key = 'sub:' + index;
    const item = { key, kind: 'sub', name: raw && typeof raw.name === 'string' ? raw.name.slice(0, 40) : '订阅 ' + (index + 1), action: 'skip', reason: '', changes: [], canSelect: false, selected: !chosen || chosen.has(key) };
    if (item.selected) selected.push(key);
    items.push(item);
    let value;
    try { value = cleanSub(raw); } catch (_) { item.reason = '订阅参数无效'; continue; }
    const id = /^[\w-]{1,36}$/.test(String(raw.id || '')) ? String(raw.id) : crypto.randomUUID().slice(0, 8);
    if (subs.some((s) => s.id === id)) { item.reason = '订阅 ID 已存在，保留当前订阅'; continue; }
    item.canSelect = true;
    if (!item.selected) { item.reason = '保留当前配置'; continue; }
    if (subs.length >= 100) { item.reason = '订阅数量已达 100 个'; continue; }
    const remapNode = (node) => {
      const split = node.indexOf('|'), old = node.slice(0, split);
      return split > 0 && old !== 'c' && restoredIds.has(old) ? restoredIds.get(old) + node.slice(split) : node;
    };
    value.servers = Array.from(new Set(value.servers.map((serverId) => restoredIds.get(serverId) || serverId)));
    if (value.servers.some((serverId) => !serverIds.has(serverId))) { item.reason = '引用的服务器未导入或不存在，请调整服务器选择'; continue; }
    value.names = Object.fromEntries(Object.entries(value.names).map(([node, name]) => [remapNode(node), name]));
    value.exclude = value.exclude.map(remapNode);
    item.changes = [
      { field: '服务器', before: '—', after: value.servers.length + ' 台' },
      { field: '自定义节点', before: '—', after: value.custom.length + ' 个' },
      { field: '启用状态', before: '—', after: value.enabled ? '启用' : '停用' },
      { field: '到期时间', before: '—', after: value.expires ? String(value.expires) : '无' },
      { field: '订阅 Token', before: '未设置', after: /^[a-f0-9]{32}$/.test(String(raw.token || '')) ? '从备份恢复' : '重新生成' },
    ];
    item.action = 'add';
    subs.push({ ...value, id, token: /^[a-f0-9]{32}$/.test(String(raw.token || '')) ? raw.token : randHex(16), created: Number(raw.created) || Date.now(), rotated: Date.now() });
  }
  if (incomingSubs.length > 100) items.push({ key: 'sub:limit', kind: 'sub', name: '其余 ' + (incomingSubs.length - 100) + ' 个订阅', action: 'skip', reason: '单次最多导入 100 个订阅', changes: [], canSelect: false });
  selected.sort();
  const previewHash = previewId + '.' + b64url(await crypto.subtle.sign('HMAC', await sessionKey(env), enc.encode(JSON.stringify([data, selected, rawServers, rawSubs, previewId, env.DATA_KEY || '']))));
  const view = {
    previewHash, selected, items,
    added: items.filter((item) => item.kind === 'server' && item.action === 'add').length,
    updated: items.filter((item) => item.kind === 'server' && item.action === 'update').length,
    subs: items.filter((item) => item.kind === 'sub' && item.action === 'add').length,
    skipped: items.filter((item) => item.action === 'skip').length,
  };
  return { view, servers, subs, rawServers, rawSubs };
}

// ------------------------------------------------------------------ 最新版本
// 面板单独请求版本信息。缓存过期时等到更新结果，避免这一页一直显示旧版本。
async function latestVersions(env, refresh) {
  const cached = await kvJson(env, 'latest', null);
  if (!refresh && cached && Array.isArray(cached.releases) &&
      channelVersion(cached.core, CORE_STABLE) === cached.core && channelVersion(cached.corePre, CORE_PRE) === cached.corePre && Date.now() - cached.t < 1800000) return cached;
  try {
    return await fetchLatest(env);
  } catch (e) {
    if (!cached || (refresh && !e.retryable)) throw e;
    return { ...cached, core: channelVersion(cached.core, CORE_STABLE),
      corePre: channelVersion(cached.corePre, CORE_PRE),
      releases: Array.isArray(cached.releases) ? cached.releases : [], stale: true, refreshError: e.message };
  }
}

export function parseScriptReleases(text) {
  const releases = [];
  let current = null;
  for (const line of String(text).replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const header = line.match(/^\s*(v\d+(?:\.\d+){1,3})\s*更新内容\s*[：:]\s*$/);
    if (header) {
      current = { version: header[1], notes: [] };
      releases.push(current);
    } else if (current) {
      current.notes.push(line);
    }
  }
  for (const release of releases) {
    while (release.notes.length && !release.notes[0].trim()) release.notes.shift();
    while (release.notes.length && !release.notes[release.notes.length - 1].trim()) release.notes.pop();
  }
  return releases;
}

async function recentCoreNotes() {
  const response = await fetch('https://api.github.com/repos/SagerNet/sing-box/releases?per_page=10', {
    signal: AbortSignal.timeout(4000), headers: { 'user-agent': 'sbyg-worker/' + VERSION },
  });
  if (!response.ok) return {};
  const rows = await response.json();
  const notes = {};
  for (const row of Array.isArray(rows) ? rows.slice(0, 10) : []) {
    const v = String(row?.tag_name || '').replace(/^v/, '');
    if (row?.draft || !coreVersionAllowed(v) || typeof row.body !== 'string') continue;
    const text = row.body.slice(0, 12000).split('\n').filter(l => /^ *[-*] /.test(l))
      .slice(0, 6).map(l => l.replace(/^ *[-*] /, '').replace(/\[([^\]]+)\]\([^)]+\)/g, '$1'))
      .join(' / ').replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, 400);
    if (text) notes[v] = text;
  }
  return notes;
}

async function fetchLatest(env) {
  const deadline = AbortSignal.timeout(10000);
  const get = async (f) => {
    for (let attempt = 0; ; attempt++) {
      let response, failure;
      try {
        response = await fetch(UPSTREAM + '/' + f, {
          cache: 'no-store', signal: deadline, headers: { 'user-agent': 'sbyg-worker/' + VERSION, 'accept-encoding': 'identity' },
        });
      } catch (_) {
        failure = httpError(502, '连接 GitHub 版本文件 ' + f + ' 失败或超时');
        failure.retryable = true;
      }
      if (response?.status === 200) {
        try { return await response.text(); }
        catch (e) { throw httpError(502, '读取 GitHub 版本文件 ' + f + ' 失败：' + e.message); }
      }
      if (response) {
        await response.body?.cancel().catch(() => {});
        failure = httpError(502, '获取 GitHub 版本文件 ' + f + ' 失败：HTTP ' + response.status);
        failure.retryable = [429, 502, 503, 504].includes(response.status);
      }
      if (attempt === 2 || !failure.retryable || deadline.aborted) throw failure;
      await new Promise((resolve) => setTimeout(resolve, 250 * (attempt + 1) + Math.random() * 150));
      if (deadline.aborted) throw failure;
    }
  };
  // GitHub 可能对 gzip 表示返回范围响应，部分压缩流无法完整解码。
  const [ver, agent, coreNotes, core] = await Promise.all([
    get('version'),
    get('sbagent.py'),
    recentCoreNotes().catch(() => ({})),
    coreVersions(deadline).catch(() => ({})),
  ]);
  const releases = parseScriptReleases(ver);
  const script = releases[0]?.version || '';
  const notes = releases[0]?.notes.filter((x) => x.trim()) || [];
  const m = agent.match(/^VERSION[ \t]*=[ \t]*(["'])(\d+(?:\.\d+){1,3})\1/m);
  if (!/^v\d+(?:\.\d+){1,3}$/.test(script) || !m) throw httpError(502, 'GitHub 版本文件内容无法识别');
  const out = { t: Date.now(), script, agent: m[2], notes, releases, coreNotes, core: core.latest || '', corePre: core.prerelease || '' };
  await env.SBYG_KV.put('latest', JSON.stringify(out)).catch(() => {});
  return out;
}

const CORE_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}(-(alpha|beta|rc)\.\d{1,3})?$/;
const CORE_STABLE = '1.14.11';
const CORE_PRE = '1.15.0-beta.6';
function channelVersion(v, fallback) {
  return coreVersionAllowed(v) && v.includes('-') === fallback.includes('-') &&
    cmpKey(coreKey(v), coreKey(fallback)) >= 0 ? v : fallback;
}
function coreKey(v) {
  const [main, pre] = v.split('-');
  const n = main.split('.').map(Number);
  if (!pre) return n.concat([1, 0]);
  const [kind, num] = pre.split('.');
  return n.concat([0, ({ alpha: 0, beta: 1, rc: 2 }[kind] || 0) * 1000 + Number(num || 0)]);
}
function cmpKey(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) - (b[i] || 0);
  return 0;
}
function coreVersionAllowed(v) {
  return typeof v === 'string' && CORE_RE.test(v);
}

export async function coreVersions(signal) {
  let vers = [];
  try {
    const r = await fetch('https://data.jsdelivr.com/v1/package/gh/SagerNet/sing-box', { signal });
    if (r.ok) vers = (await r.json()).versions || [];
  } catch (_) { /* 改用 GitHub API */ }
  if (!Array.isArray(vers) || !vers.length) {
    vers = [];
    try {
      const r = await fetch('https://api.github.com/repos/SagerNet/sing-box/releases?per_page=30', { signal, headers: { 'user-agent': 'sbyg-worker/' + VERSION } });
      if (r.ok) vers = (await r.json()).map((x) => String(x.tag_name || '').replace(/^v/, ''));
    } catch (_) { /* 使用固定修补版 */ }
  }
  vers = [...new Set([CORE_STABLE, CORE_PRE, ...vers.filter(coreVersionAllowed)])].sort((a, b) => cmpKey(coreKey(b), coreKey(a)));
  return { latest: vers.find((v) => !v.includes('-')),
    prerelease: vers.find((v) => v.includes('-')) };
}

// ------------------------------------------------------------------ IP 归属地（公开IP库，结果缓存30天）
export function isPublicIp(ip) {
  const a = parseIp(ip);
  if (!a) return false;
  const priv = a.bits === 32
    ? ['10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '0.0.0.0/8', '224.0.0.0/4', '240.0.0.0/4']
    : ['::1/128', 'fc00::/7', 'fe80::/10', '::/128', 'ff00::/8'];
  return !priv.some((c) => ipInCidr(ip, c));
}

async function geoIpWhois(ip) {
  try {
    const response = await fetch('https://ipwho.is/' + encodeURIComponent(ip) + '?lang=zh-CN&fields=success,country,country_code,region,city,connection', { signal: AbortSignal.timeout(4000) });
    if (!response.ok) return null;
    const j = await response.json();
    const c = j.connection || {};
    return j.success ? { country: j.country, cc: j.country_code, region: j.region, city: j.city, isp: c.isp, org: c.org, as: c.asn ? 'AS' + c.asn : '' } : null;
  } catch (_) {
    return null;
  }
}

async function geoLookup(env, ctx, settings, ips) {
  const out = {};
  const miss = [];
  const uniq = [...new Set(ips.map((x) => String(x).trim()).filter(Boolean))].slice(0, 300);
  const publicIps = [];
  for (const ip of uniq) {
    if (!parseIp(ip)) continue;
    if (isPublicIp(ip)) publicIps.push(ip);
    else out[ip] = { local: true };
  }
  for (let i = 0; i < publicIps.length; i += 100) {
    const part = publicIps.slice(i, i + 100);
    const cached = await env.SBYG_KV.get(part.map((ip) => 'geo:' + ip));
    for (const ip of part) {
      let value = null;
      try { value = JSON.parse(cached.get('geo:' + ip) || 'null'); } catch (_) { /* 损坏缓存按未命中处理 */ }
      if (value) out[ip] = value;
      else miss.push(ip);
    }
  }
  if (!miss.length || settings.geo === 'off') return out;
  const found = {};
  if (settings.geo === 'ipwhois') {
    // Worker 单次请求的外部子请求数有限（免费版50），每次最多查询40个，其余由前端分批再请求
    await mapLimit(miss.slice(0, 40), 6, async (ip) => {
      const value = await geoIpWhois(ip);
      if (value) found[ip] = value;
    });
  } else {
    // ip-api.com 批量接口：每次最多100个IP（免费版仅 http，限非商业用途）
    for (let i = 0; i < miss.length; i += 100) {
      try {
        const r = await fetch('http://ip-api.com/batch?lang=zh-CN&fields=status,query,country,countryCode,regionName,city,isp,org,as,mobile,proxy,hosting', {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(miss.slice(i, i + 100)), signal: AbortSignal.timeout(4000),
        });
        for (const j of await r.json()) {
          if (j.status === 'success') found[j.query] = { country: j.country, cc: j.countryCode, region: j.regionName, city: j.city, isp: j.isp, org: j.org, as: j.as, mobile: j.mobile, proxy: j.proxy, hosting: j.hosting };
        }
      } catch (_) { /* 查询失败不影响结果 */ }
    }
  }
  Object.assign(out, found);
  const p = Promise.all(Object.entries(found).map(([ip, v]) => env.SBYG_KV.put('geo:' + ip, JSON.stringify(v), { expirationTtl: 30 * 86400 }))).catch(() => {});
  if (ctx && ctx.waitUntil) ctx.waitUntil(p);
  return out;
}

// ------------------------------------------------------------------ 节点链接缓存与订阅
async function agentCall(env, srv, action, params, timeoutMs) {
  const data = await callAgent(srv, action, params, timeoutMs || (action === 'reset' ? 300000 : 60000));
  if ((action === 'links' || action === 'reset') && data && Array.isArray(data.links)) {
    // rev：节点参数版本（sbagent 1.4.1 起随链接返回），Cron 据此判断缓存是否需要刷新
    await env.SBYG_KV.put('links:' + srv.id, JSON.stringify({ t: Date.now(), links: data.links, subs: data.subs || [], rev: data.rev || '' }));
  }
  return data;
}

async function refreshLinks(env, srv, rev) {
  const data = await callAgent(srv, 'links', {}, 20000);
  const c = { t: Date.now(), links: data.links || [], subs: data.subs || [], rev: data.rev || rev || '' };
  await env.SBYG_KV.put('links:' + srv.id, JSON.stringify(c));
  return c;
}

async function linkOverview(env) {
  const servers = await getServers(env, false);
  return Promise.all(servers.map(async (s) => {
    const c = await kvJson(env, 'links:' + s.id, null);
    return { id: s.id, name: s.name, t: c ? c.t : 0, protos: c ? [...new Set(c.links.map(linkProto))] : [], count: c ? c.links.length : 0 };
  }));
}

export function linkProto(l) {
  const n = String((l && l.name) || '');
  if (n.startsWith('vless')) return 'vless';
  if (n.includes('argo')) return 'vmess-argo';
  if (n.startsWith('vmess')) return 'vmess';
  if (n.startsWith('hysteria2')) return 'hysteria2';
  if (n.startsWith('tuic')) return 'tuic';
  if (n.startsWith('anytls')) return 'anytls';
  return 'other';
}

export function linkName(link) {
  if (link.startsWith('vmess://')) {
    try { return JSON.parse(dec.decode(b64decode(link.slice(8).trim()))).ps || ''; } catch (_) { return ''; }
  }
  const i = link.indexOf('#');
  if (i < 0) return '';
  try { return decodeURIComponent(link.slice(i + 1)); } catch (_) { return link.slice(i + 1); }
}

const PROTO_LABEL = { vless: 'Vless', vmess: 'Vmess', 'vmess-argo': 'Vmess-Argo', hysteria2: 'Hy2', tuic: 'Tuic', anytls: 'Anytls', other: '节点' };

export function applyTpl(tpl, v) {
  return String(tpl || '{server}-{proto}').replace(/\{(\w+)\}/g, (all, k) => (v[k] !== undefined && v[k] !== null ? String(v[k]) : all)).slice(0, 64);
}

function dedupeName(name, used) {
  let n = name, i = 2;
  while (used.has(n)) n = name + '-' + i++;
  used.add(n);
  return n;
}

async function subNodes(env, ids) {
  const [servers, caches] = await Promise.all([getServers(env, false), Promise.all(ids.map((id) => kvJson(env, 'links:' + id, null)))]);
  const out = [];
  for (const [i, id] of ids.entries()) {
    const srv = servers.find((s) => s.id === id);
    if (!srv) continue;
    const c = caches[i];
    for (const l of (c && c.links) || []) {
      out.push({ key: id + '|' + l.name, serverId: id, server: srv.name, group: srv.group || '', proto: linkProto(l), label: l.name, orig: linkName(l.link) });
    }
  }
  return out;
}

export function renameLink(link, name) {
  if (link.startsWith('vmess://')) {
    try {
      const obj = JSON.parse(dec.decode(b64decode(link.slice(8).trim())));
      obj.ps = name;
      return 'vmess://' + b64(enc.encode(JSON.stringify(obj)));
    } catch (_) {
      return link;
    }
  }
  const i = link.indexOf('#');
  return (i >= 0 ? link.slice(0, i) : link) + '#' + encodeURIComponent(name);
}

async function getSubs(env) {
  return kvJson(env, 'subs', []);
}

const LINK_RE = /^(vless|vmess|hysteria2|hy2|tuic|anytls|trojan|ss|ssr|socks|wireguard|naive\+https):\/\/\S+$/i;

function cleanSub(b) {
  if (!b || typeof b !== 'object') throw httpError(400, '参数错误');
  const custom = (Array.isArray(b.custom) ? b.custom : String(b.custom || '').split(/\r?\n/)).map((x) => String(x).trim()).filter(Boolean);
  const badLink = custom.find((x) => !LINK_RE.test(x) || x.length > 4000);
  if (badLink) throw httpError(400, '无效的节点链接：' + badLink.slice(0, 60));
  if (custom.length > 500) throw httpError(400, '自定义节点最多500个');
  const protos = (Array.isArray(b.protos) ? b.protos : []).filter((x) => ['vless', 'vmess', 'vmess-argo', 'hysteria2', 'tuic', 'anytls'].includes(x));
  const names = {};
  if (b.names && typeof b.names === 'object') {
    for (const [k, v] of Object.entries(b.names).slice(0, 2000)) {
      const name = String(v || '').trim().slice(0, 64);
      if (name) names[String(k).slice(0, 120)] = name;
    }
  }
  return {
    name: String(b.name || '订阅').slice(0, 40), servers: (Array.isArray(b.servers) ? b.servers : []).map(String).slice(0, 200),
    protos, custom, rename: !!b.rename, tpl: String(b.tpl || '{server}-{proto}').slice(0, 64), names,
    exclude: (Array.isArray(b.exclude) ? b.exclude : []).map((x) => String(x).slice(0, 120)).slice(0, 2000),
    enabled: b.enabled !== false, note: String(b.note || '').slice(0, 200), expires: Number(b.expires) || 0,
  };
}

async function saveSub(env, body) {
  const subs = await getSubs(env);
  const v = cleanSub(body);
  if (body.id) {
    const i = subs.findIndex((s) => s.id === body.id);
    if (i < 0) throw httpError(404, '订阅不存在');
    subs[i] = { ...subs[i], ...v };
  } else {
    if (subs.length >= 100) throw httpError(400, '订阅最多100个');
    subs.push({ id: crypto.randomUUID().slice(0, 8), ...v, token: randHex(16), created: Date.now(), rotated: Date.now() });
  }
  await env.SBYG_KV.put('subs', JSON.stringify(subs));
}

async function subsView(env, origin) {
  const subs = await getSubs(env);
  return Promise.all(subs.map(async (s) => ({ ...s, url: origin + '/sub/' + s.token, stat: await kvJson(env, 'substat:' + s.id, null) })));
}

// 节点名优先级：单独设置的名称 > 命名模板（开启时）> 原名称；重名自动加序号
// 节点键 = 服务器ID|链接类型（如 vless-reality），重置参数后不变，因此自定义名称在重置后依然有效
export async function buildSubLines(env, sub) {
  const servers = await getServers(env, false);
  const byId = new Map(servers.map((s) => [s.id, s]));
  const names = sub.names || {};
  const exclude = new Set(sub.exclude || []);
  const used = new Set();
  const lines = [];
  let n = 0;
  const emit = (link, key, vars, useTpl) => {
    if (exclude.has(key)) return;
    n += 1;
    let name = names[key] || (sub.rename && useTpl ? applyTpl(sub.tpl, { ...vars, n, orig: linkName(link) }) : '');
    if (name) lines.push(renameLink(link, dedupeName(name, used)));
    else lines.push(link);
  };
  // 各服务器的节点缓存并行读取（缺缓存的并行向服务器获取），再按订阅中的顺序输出
  const caches = await mapLimit(sub.servers, 5, async (id) => {
    const srv = byId.get(id);
    if (!srv) return null;
    const cache = await kvJson(env, 'links:' + id, null);
    // 只有缓存缺失、需要向服务器获取时才解密该服务器的 Token
    return [srv, cache || await refreshLinks(env, await openToken(env, srv)).catch(() => null)];
  });
  for (const item of caches) {
    if (!item || !item[1]) continue;
    const [srv, cache] = item, id = srv.id;
    for (const l of cache.links) {
      const proto = linkProto(l);
      if (sub.protos.length && !sub.protos.includes(proto)) continue;
      emit(l.link, id + '|' + l.name, { server: srv.name, group: srv.group || '', proto: PROTO_LABEL[proto] || proto, type: l.name, host: srv.host }, true);
    }
  }
  // 自定义节点保留自己的名称，只有单独命名时才修改
  sub.custom.forEach((link, i) => emit(link, 'c|' + i, {}, false));
  return lines;
}

async function serveSub(request, env, ctx, token) {
  const notFound = () => new Response('Not Found', { status: 404 });
  if (!/^[a-f0-9]{32}$/.test(token) || !env.SBYG_KV) return notFound();
  const sub = (await getSubs(env)).find((s) => s.token === token);
  if (!sub || sub.enabled === false || (sub.expires && Date.now() > sub.expires)) return notFound();
  const ip = clientIp(request);
  const statKey = 'substat:' + sub.id;
  const [lines, stat] = await Promise.all([buildSubLines(env, sub), kvJson(env, statKey, { hits: 0, ips: [] })]);
  const known = stat.ips.find((x) => x.ip === ip);
  if (known) { known.last = Date.now(); known.n = (known.n || 0) + 1; } else stat.ips.unshift({ ip, cc: (request.cf && request.cf.country) || '', first: Date.now(), last: Date.now(), n: 1 });
  stat.ips = stat.ips.slice(0, 50);
  stat.hits++;
  stat.last = { t: Date.now(), ip, ua: (request.headers.get('user-agent') || '').slice(0, 100) };
  const work = [env.SBYG_KV.put(statKey, JSON.stringify(stat))];
  if (!known && stat.hits > 1) {
    const settings = await getSettings(env);
    work.push(tgEvent(settings, 'sub_ip', '📡 订阅「' + sub.name + '」被新IP访问：' + ip + ((request.cf && request.cf.country) ? ' ' + request.cf.country : '') +
      '\n累计 ' + stat.ips.length + ' 个IP。如非本人设备，请在面板中重置订阅链接与节点参数。'));
  }
  ctx.waitUntil(Promise.all(work).catch(() => {}));
  const body = lines.join('\n');
  const plain = new URL(request.url).searchParams.get('format') === 'plain';
  return new Response(plain ? body : b64(enc.encode(body)), {
    headers: {
      'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'profile-update-interval': '12',
      'content-disposition': "inline; filename*=UTF-8''" + encodeURIComponent(sub.name),
    },
  });
}

// ------------------------------------------------------------------ 定时任务：离线检测、每日报告、刷新节点缓存
export async function cronTick(env, now = Date.now()) {
  if (!env.SBYG_KV || !env.ADMIN_PASSWORD) return;
  await migrateSecrets(env);
  const settings = await getSettings(env);
  const servers = await getServers(env);
  if (!servers.length) return;
  const cacheT = {}; // 本轮读到的节点缓存时间（0 = 无缓存），避免下面再逐台读取 KV
  {
    const health = await kvJson(env, 'health', {});
    let changed = false;
    const msgs = [];
    await mapLimit(servers, 5, async (s) => {
      const h = health[s.id] || { fails: 0, down: false };
      let ok = true, err = '';
      try {
        const [pong, cache] = await Promise.all([callAgent(s, 'ping', {}, 15000), kvJson(env, 'links:' + s.id, null)]);
        cacheT[s.id] = cache ? cache.t : 0;
        // 参数版本变化（VPS 上重置/定时重置/泄露自动重置/改端口等）→ 立即刷新订阅使用的节点缓存
        if (pong.rev && (!cache || cache.rev !== pong.rev)) {
          const c = await refreshLinks(env, s, pong.rev).catch(() => null);
          if (c) cacheT[s.id] = c.t;
        }
      } catch (e) { ok = false; err = e.message; }
      if (ok) {
        if (h.down) msgs.push(['recover', '✅ 服务器恢复：' + s.name + '\n离线时长：' + Math.round((now - h.since) / 60000) + ' 分钟']);
        if (!health[s.id] || h.fails || h.down) changed = true; // 首次检测也记录，便于面板显示状态
        health[s.id] = { fails: 0, down: false, last: now };
      } else {
        h.fails = (h.fails || 0) + 1;
        if (!h.down && h.fails >= settings.monitor.failCount) {
          h.down = true;
          h.since = now;
          msgs.push(['offline', '🔴 服务器离线：' + s.name + '（' + s.host + ':' + s.port + '）\n原因：' + err]);
        }
        h.err = err.slice(0, 120);
        health[s.id] = h;
        changed = true;
      }
    });
    if (changed) await env.SBYG_KV.put('health', JSON.stringify(health));
    if (settings.monitor.enabled) for (const [ev, text] of msgs) await tgEvent(settings, ev, text);
  }
  const hourKey = 'cyc:' + Math.floor(now / 3600000);
  const telegramReady = !!(settings.tg.token && settings.tg.chat);
  if (telegramReady && settings.tg.events.cycle && servers.some((s) => s.cycle && s.cycle.mode !== 'off') && !(await env.SBYG_KV.get(hourKey))) {
    if (await cycleCheck(env, settings, servers, now)) await env.SBYG_KV.put(hourKey, '1', { expirationTtl: 7200 });
  }
  const wantReport = telegramReady && (settings.tg.events.daily || (settings.tg.events.traffic && settings.trafficAlertGB > 0));
  if (wantReport) {
    const day = new Date(zonedClock.wall(now, settings.tz)).toISOString().slice(0, 10);
    const midnight = Date.parse(day + 'T00:00:00Z');
    const reportAt = zonedClock.instant(midnight + settings.reportHour * 3600000, settings.tz);
    if (now >= reportAt && !(await env.SBYG_KV.get('report:' + day))) {
      await dailyReport(env, settings, servers, midnight, day);
    }
  }
  // 每次最多刷新一台缓存过期的服务器节点链接，供订阅使用
  const stale = [];
  for (const s of servers) {
    const t = cacheT[s.id]; // 只刷新在线（本轮 ping 成功）且已有缓存的服务器
    if (t && now - t > settings.linkCacheHours * 3600000) stale.push([t, s]);
  }
  stale.sort((a, b) => a[0] - b[0]);
  if (stale.length) await refreshLinks(env, stale[0][1]).catch(() => {});
}

async function cycleCheck(env, settings, servers, now) {
  const results = await mapLimit(servers.filter((s) => s.cycle && s.cycle.mode !== 'off'), 3, async (s) => {
    let complete = true;
    let d;
    try { d = await serverCycle(s, settings, now); } catch (_) { return false; }
    const day = (t) => new Date(zonedClock.wall(t, settings.tz)).toISOString().slice(0, 10);
    const span = (x) => day(x.start) + ' ~ ' + day(x.end - 1);
    const fmtq = (x) => fmtBytes(x.used) + (x.quota ? ' / ' + fmtBytes(x.quota) + '（' + x.pct + '%）' : '');
    // 上一周期结算：每个周期只发送一次
    const pk = 'cs:' + s.id + ':' + d.prev.start;
    if (d.prev.available && !(await env.SBYG_KV.get(pk))) {
      const sent = await tgSend(settings, '🧾 ' + s.name + ' 上一流量周期结算\n' + span(d.prev) + '：' + fmtq(d.prev) + '\n（↑' + fmtBytes(d.prev.up) + ' ↓' + fmtBytes(d.prev.down) + '，' + (d.prev.source === 'nic' ? '网卡流量' : '代理流量') + '）');
      if (sent.ok) await env.SBYG_KV.put(pk, '1', { expirationTtl: 400 * 86400 });
      else complete = false;
    }
    if (d.cur.available && d.cur.quota && d.cur.pct >= s.cycle.alertPct) {
      const ak = 'qa:' + s.id + ':' + d.cur.start + ':' + (d.cur.pct >= 100 ? 100 : s.cycle.alertPct);
      if (!(await env.SBYG_KV.get(ak))) {
        const sent = await tgSend(settings, (d.cur.pct >= 100 ? '⛔ ' : '⚠️ ') + s.name + ' 本周期流量已用 ' + fmtq(d.cur) + '\n周期：' + span(d.cur));
        if (sent.ok) await env.SBYG_KV.put(ak, '1', { expirationTtl: 400 * 86400 });
        else complete = false;
      }
    }
    return complete;
  });
  return results.every(Boolean);
}

// 每个键独立确认，批量读取避免为每台服务器单独查询 KV。
async function pendingReport(env, key, enabled, servers) {
  const pending = new Set();
  if (!enabled || await env.SBYG_KV.get(key)) return pending;
  for (let i = 0; i < servers.length; i += 100) {
    const part = servers.slice(i, i + 100);
    const sent = await env.SBYG_KV.get(part.map(s => key + ':' + s.id));
    for (const s of part) if (!sent.get(key + ':' + s.id)) pending.add(s.id);
  }
  return pending;
}

async function deliverReport(env, settings, key, heading, pending, rows, field) {
  if (!pending.size) return;
  const groups = [];
  let ids = [], text = heading;
  for (const row of rows) {
    if (!pending.has(row.id) || row[field] == null) continue;
    const line = row[field];
    if (line && text.length + line.length + 1 > 3900 && ids.length) {
      groups.push({ ids, text });
      ids = []; text = heading;
    }
    ids.push(row.id);
    if (line) text += (text ? '\n' : '') + line;
  }
  if (ids.length) groups.push({ ids, text });
  let remaining = pending.size;
  for (const group of groups) {
    if (group.text && !(await tgSend(settings, group.text)).ok) continue;
    remaining -= group.ids.length;
    if (!remaining) await env.SBYG_KV.put(key, '1', { expirationTtl: 172800 });
    else await mapLimit(group.ids, 5, id => env.SBYG_KV.put(key + ':' + id, '1', { expirationTtl: 172800 }));
  }
}

async function dailyReport(env, settings, servers, midnight, day) {
  const dailyKey = 'report:' + day + ':daily', trafficKey = 'report:' + day + ':traffic';
  const [daily, traffic] = await Promise.all([
    pendingReport(env, dailyKey, settings.tg.events.daily, servers),
    pendingReport(env, trafficKey, settings.tg.events.traffic && settings.trafficAlertGB > 0, servers),
  ]);
  if (!daily.size && !traffic.size) return;
  const yesterday = midnight - 86400000;
  const start = Math.floor(zonedClock.instant(yesterday, settings.tz) / 3600000) * 3600;
  const end = Math.floor(zonedClock.instant(midnight, settings.tz) / 3600000) * 3600;
  const rows = await mapLimit(servers.filter(s => daily.has(s.id) || traffic.has(s.id)), 5, async s => {
    const prefix = '• ' + s.name + '：';
    try {
      const d = await callAgent(s, 'traffic', { start, end, group: 'ip', limit: 3 }, 30000);
      const hasSample = d.total && (Number.isFinite(d.total.sampled) ? d.total.sampled > 0 : d.enabled || d.total.up || d.total.down);
      if (!hasSample) return { id: s.id, daily: prefix + (d.enabled ? '暂无采样数据' : '流量统计未开启'), alert: d.enabled ? null : '' };
      const total = d.total.up + d.total.down;
      const top = d.rows.slice(0, 3).map(r => String(r.key).slice(0, 128) + ' ' + fmtBytes(r.up + r.down)).join('，');
      return { id: s.id,
        daily: prefix + '↑' + fmtBytes(d.total.up) + ' ↓' + fmtBytes(d.total.down) + (d.enabled ? '' : '（当前统计已关闭）') + (top ? '\n  Top：' + top : ''),
        alert: total > settings.trafficAlertGB * GB ? '⚠️ ' + s.name + ' 昨日流量 ' + fmtBytes(total) + '，超过 ' + settings.trafficAlertGB + ' GB' : '' };
    } catch (e) {
      return { id: s.id, daily: prefix + '获取失败（' + String(e.message).slice(0, 180) + '）', alert: null };
    }
  });
  await deliverReport(env, settings, dailyKey, '📊 ' + new Date(yesterday).toISOString().slice(0, 10) + ' 流量日报', daily, rows, 'daily');
  await deliverReport(env, settings, trafficKey, '', traffic, rows, 'alert');
}

function fmtBytes(n) {
  n = Number(n) || 0;
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(2) : String(n)) + ' ' + u[i];
}

// ------------------------------------------------------------------ 与服务器 sbagent 通信
// 报文格式与 sbagent.py 一致：
//   {"v":1,"iv":b64,"ct":b64,"z":0|1,"mac":b64}
//   mac = HMAC-SHA256(SHA256("sbyg-mac:"+token), "v1|" + ("z"|"-") + iv + ct)
//   ct  = AES-256-CBC(SHA256("sbyg-enc:"+token), iv, z ? zlib(明文) : 明文)
// isolate 内缓存派生出的密钥（不可导出的 CryptoKey）：Cron/面板反复调用同一台服务器时省去 2 次哈希与 2 次导入
const KEY_CACHE = new Map();
export function deriveKeys(token) {
  let p = KEY_CACHE.get(token);
  if (!p) {
    if (KEY_CACHE.size >= 256) KEY_CACHE.delete(KEY_CACHE.keys().next().value);
    p = deriveKeysRaw(token);
    KEY_CACHE.set(token, p);
    p.catch(() => { if (KEY_CACHE.get(token) === p) KEY_CACHE.delete(token); });
  }
  return p;
}

async function deriveKeysRaw(token) {
  const e = await crypto.subtle.digest('SHA-256', enc.encode('sbyg-enc:' + token));
  const m = await crypto.subtle.digest('SHA-256', enc.encode('sbyg-mac:' + token));
  return {
    enc: await crypto.subtle.importKey('raw', e, { name: 'AES-CBC' }, false, ['encrypt', 'decrypt']),
    mac: await crypto.subtle.importKey('raw', m, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
  };
}

function macInput(iv, ct, z) {
  const head = enc.encode(z ? 'v1|z' : 'v1|-');
  const out = new Uint8Array(head.length + iv.length + ct.length);
  out.set(head, 0);
  out.set(iv, head.length);
  out.set(ct, head.length + iv.length);
  return out;
}

const AGENT_RESPONSE_LIMIT = 16 * 1024 * 1024;
const AGENT_HEADER_LIMIT = 16 * 1024;

async function streamBytes(data, stream, limit) {
  let output = new Blob([data]).stream().pipeThrough(stream);
  if (limit !== undefined) {
    let size = 0;
    output = output.pipeThrough(new TransformStream({ transform(chunk, controller) {
      size += chunk.byteLength;
      if (size > limit) throw httpError(502, '解压后的服务器响应过大');
      controller.enqueue(chunk);
    } }));
  }
  const res = new Response(output);
  return new Uint8Array(await res.arrayBuffer());
}

export async function seal(obj, keys) {
  let pt = enc.encode(JSON.stringify(obj));
  const z = pt.length > 512;
  if (z) pt = await streamBytes(pt, new CompressionStream('deflate'));
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, keys.enc, pt));
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', keys.mac, macInput(iv, ct, z)));
  return { v: 1, iv: b64(iv), ct: b64(ct), z: z ? 1 : 0, mac: b64(mac) };
}

export async function unseal(env, keys) {
  const iv = b64decode(env.iv), ct = b64decode(env.ct), mac = b64decode(env.mac);
  const z = !!env.z;
  if (env.v !== 1 || iv.length !== 16 || !(await crypto.subtle.verify('HMAC', keys.mac, mac, macInput(iv, ct, z)))) {
    throw new Error('响应签名校验失败');
  }
  let pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, keys.enc, ct));
  if (z) pt = await streamBytes(pt, new DecompressionStream('deflate'), AGENT_RESPONSE_LIMIT);
  if (pt.byteLength > AGENT_RESPONSE_LIMIT) throw httpError(502, '解密后的服务器响应过大');
  return JSON.parse(dec.decode(pt));
}

export async function diagnoseServer(srv, send = callAgent) {
  const stages = [
    { label: '已保存配置', state: 'pass', detail: '已读取这一台服务器的保存配置', next: '配置修改后重新保存并测试' },
    { label: 'TCP/HTTP响应', state: 'unknown', detail: '尚未收到HTTP响应', next: '在VPS运行sb → 19 → 10，并核对TCP防火墙与安全组' },
    { label: '认证与报文', state: 'unknown', detail: '尚未完成加密报文身份验证', next: '核对Token、API路径、IP白名单与双方系统时间' },
    { label: '只读状态', state: 'pending', detail: '等待认证探活完成', next: '探活成功后检查read权限与服务状态' },
  ];
  const stateNames = { pass: '已确认', warn: '需处理', unknown: '未知', pending: '未执行' };
  const result = () => ({ stages, summary: '面板接入诊断\n' + stages.map(s => s.label + ' [' + stateNames[s.state] + '] ' + s.detail + '\n下一步 ' + s.next).join('\n') });
  if (srv.tokenError) {
    stages[0] = { label: '已保存配置', state: 'warn', detail: '保存的凭据无法读取', next: '核对DATA_KEY配置后重新保存服务器Token' };
    return result();
  }
  const observe = (phase, status) => {
    if (phase === 'http') {
      stages[1].state = 'pass';
      stages[1].detail = '已收到HTTP响应（' + status + '）';
    }
    if (phase === 'authenticated') {
      stages[2].state = 'pass';
      stages[2].detail = '响应签名与请求绑定校验通过';
    }
  };
  try {
    const pong = await send(srv, 'ping', {}, 15000, undefined, observe);
    if (!pong || pong.pong !== true) {
      stages[2].state = 'warn';
      stages[2].detail = '已验证的响应未确认探活成功';
      return result();
    }
  } catch (_) {
    stages[3].detail = '探活未完成，尚未执行状态查询';
    return result();
  }
  try {
    const status = await send(srv, 'status', {}, 15000, undefined, observe);
    stages[3] = { label: '只读状态', state: status && typeof status.active === 'boolean' ? 'pass' : 'warn',
      detail: status && typeof status.active === 'boolean' ? 'read权限可用，Sing-box' + (status.active ? '运行中' : '未运行') : '收到状态响应，未取得服务运行字段',
      next: status && status.active ? '接入已完成，可继续查看服务器状态' : '在VPS检查Sing-box配置与服务状态' };
  } catch (e) {
    const missingRead = /^权限不足：此 Token 未授予 read 权限/.test(String(e.message || ''));
    stages[3] = { label: '只读状态', state: 'warn', detail: missingRead ? '认证成功，未授予read权限' : '认证探活成功，状态查询未完成',
      next: missingRead ? '在VPS的sb菜单19授予read权限后重新测试' : '在VPS运行sb → 19 → 10，核对服务与权限后重试' };
  }
  return result();
}

export async function callAgent(srv, action, params, timeoutMs = 60000, openSocket = connect, observe) {
  if (srv.tokenError) throw httpError(500, srv.tokenError);
  const keys = await deriveKeys(srv.token);
  const nonce = hex(crypto.getRandomValues(new Uint8Array(16)));
  const req = { ts: Math.floor(Date.now() / 1000), nonce, action, params };
  const body = enc.encode(JSON.stringify(await seal(req, keys)));
  const resp = await httpPost(srv.host, srv.port, srv.path || '/api', body, timeoutMs, openSocket);
  if (observe) observe('http', resp.status);
  if (resp.status === 404) throw httpError(502, '服务器拒绝请求(404)：请检查Token、API路径、IP白名单，以及VPS系统时间是否准确');
  if (resp.status !== 200) throw httpError(502, '服务器返回 HTTP ' + resp.status);
  let out;
  try {
    out = await unseal(JSON.parse(dec.decode(resp.body)), keys);
  } catch (e) {
    if (e.status) throw e;
    throw httpError(502, '服务器响应无法解析，请检查 agent 版本和连接设置');
  }
  if (!out || out.rn !== nonce) throw httpError(502, '响应与请求不匹配');
  if (observe) observe('authenticated');
  if (!out.ok) throw httpError(502, out.error || '服务器执行失败');
  return out.data;
}

async function httpPost(host, port, path, body, timeoutMs, openSocket) {
  const hostname = String(host).replace(/^\[|\]$/g, '');
  let timer, socket, reader, writer;
  try {
    socket = openSocket({ hostname, port: Number(port) });
    socket.opened?.catch(() => {});
    socket.closed?.catch(() => {});
    const work = (async () => {
      writer = socket.writable.getWriter();
      try {
        const hostHdr = (hostname.includes(':') ? '[' + hostname + ']' : hostname) + ':' + port;
        await writer.write(enc.encode(`POST ${path} HTTP/1.1\r\nHost: ${hostHdr}\r\nUser-Agent: sbyg-worker/${VERSION}\r\n` +
          `Content-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`));
        await writer.write(body);
      } finally {
        writer?.releaseLock();
        writer = null;
      }
      reader = socket.readable.getReader();
      try { return await readAgentResponse(reader); }
      finally {
        reader?.releaseLock();
        reader = null;
      }
    })();
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(httpError(504, '连接服务器超时：请检查IP/端口与VPS防火墙')), timeoutMs);
    });
    return await Promise.race([work, timeout]);
  } catch (e) {
    if (e.status) throw e;
    const msg = String((e && e.message) || e);
    // Cloudflare 的套接字在 TCP 连不上（端口未放行、IP不对、主机名无法解析）时只报这些笼统的错误
    if (/stream was cancelled|network connection lost|connection refused|connect|socket/i.test(msg)) {
      throw httpError(502, '无法连接 ' + hostname + ':' + port + '（' + msg + '）：请确认地址是服务器公网IP，VPS防火墙与云平台安全组已放行该TCP端口（谷歌云需在「VPC网络 → 防火墙」放行），且 sbagent 正在运行');
    }
    throw httpError(502, '连接服务器失败：' + msg);
  } finally {
    clearTimeout(timer);
    // 即使底层 I/O 尚未返回，也先解锁，再关闭双向连接。
    reader?.releaseLock();
    writer?.releaseLock();
    reader = writer = null;
    if (socket) Promise.resolve().then(() => socket.close()).catch(() => { /* 已关闭 */ });
  }
}

async function readAgentResponse(reader) {
  const chunks = [];
  let total = 0, need = -1, headLen = -1, status = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > AGENT_HEADER_LIMIT + AGENT_RESPONSE_LIMIT) throw new Error('响应过大');
    chunks.push(value);
    if (headLen < 0) {
      const buf = concat(chunks, total);
      const end = indexOfCRLF2(buf.subarray(0, AGENT_HEADER_LIMIT));
      if (end < 0) {
        if (total >= AGENT_HEADER_LIMIT) throw new Error('响应头过大');
        continue;
      }
      headLen = end + 4;
      const head = dec.decode(buf.subarray(0, end));
      status = Number(head.match(/^HTTP\/1\.[01] ([1-5]\d\d)(?:[ \t]|\r\n|$)/)?.[1]);
      if (!status) throw new Error('无效的 HTTP 响应头');
      const lengths = [...head.matchAll(/^content-length:[ \t]*(.*)$/gim)];
      if (lengths.length) {
        if (lengths.length !== 1 || !/^\d+$/.test(lengths[0][1].trim())) throw new Error('无效的响应长度');
        const n = Number(lengths[0][1]);
        if (!Number.isSafeInteger(n) || n > AGENT_RESPONSE_LIMIT) throw new Error('响应过大');
        need = headLen + n;
      }
    }
    if (total - headLen > AGENT_RESPONSE_LIMIT) throw new Error('响应过大');
    if (need >= 0 && total >= need) break;
  }
  if (headLen < 0 || (need >= 0 && total < need)) throw new Error('服务器无响应或响应不完整');
  return { status, body: concat(chunks, total).subarray(headLen, need >= 0 ? need : total) };
}

function concat(chunks, total) {
  if (chunks.length === 1) return chunks[0];
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  chunks.length = 0;
  chunks.push(out);
  return out;
}

function indexOfCRLF2(b) {
  for (let i = 0; i + 3 < b.length; i++) {
    if (b[i] === 13 && b[i + 1] === 10 && b[i + 2] === 13 && b[i + 3] === 10) return i;
  }
  return -1;
}

// ------------------------------------------------------------------ 编码工具
function b64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
function b64decode(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64url(buf) {
  return b64(new Uint8Array(buf)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  return b64decode(s + '='.repeat((4 - (s.length % 4)) % 4));
}
function hex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
}

// ------------------------------------------------------------------ 前端页面
// 页面脚本（约 150KB）单独作为 /app.<内容hash>.js 提供，浏览器长期缓存，内容变化后 hash 随之改变；
// HTML 只剩样式与外壳（约 5KB），仍每次生成新的 nonce。原先整页内联且 no-store，每次打开都要重新下载并解析全部脚本
let PAGE_PARTS = null;
function pageParts() {
  if (!PAGE_PARTS) {
    const a = PAGE.indexOf('<script>'), b = PAGE.lastIndexOf('</script>');
    const js = [
      'const createZonedClock = (' + createZonedClock.toString() + ');',
      'const CORE_RE = ' + CORE_RE + ';',
      'const coreKey = (' + coreKey.toString() + ');',
      'const cmpKey = (' + cmpKey.toString() + ');',
      PAGE.slice(a + 8, b),
    ].join('\n');
    let h = 0x811c9dc5; // FNV-1a 32位
    for (let i = 0; i < js.length; i++) { h ^= js.charCodeAt(i); h = Math.imul(h, 0x01000193); }
    PAGE_PARTS = { head: PAGE.slice(0, a), tail: PAGE.slice(b + 9), js, src: '/app.' + (h >>> 0).toString(16).padStart(8, '0') + '.js' };
  }
  return PAGE_PARTS;
}

function appScript(p) {
  const P = pageParts();
  // 部署切换期间请求到旧 hash：返回当前脚本但不缓存
  return new Response(P.js, {
    headers: {
      'content-type': 'text/javascript; charset=utf-8', 'x-content-type-options': 'nosniff',
      'cache-control': p === P.src ? 'public, max-age=31536000, immutable' : 'no-store',
    },
  });
}

function page() {
  // 每次响应生成新的 nonce，CSP 只允许带该 nonce 的脚本执行（页面不使用任何内联事件属性）
  const nonce = b64(crypto.getRandomValues(new Uint8Array(16)));
  const P = pageParts();
  return new Response(P.head + '<script nonce="' + nonce + '" src="' + P.src + '"></script>' + P.tail, {
    headers: {
      'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store',
      'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
      'content-security-policy': "default-src 'self'; script-src 'nonce-" + nonce + "'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    },
  });
}

// 注意：页面脚本中不使用反引号与 ${}，以便整体放在模板字符串里；不使用 onclick 等内联事件（CSP 禁止）
const PAGE = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sing-box-yg 管理面板</title>
<meta name="color-scheme" content="light dark">
<style>
:root{--bg:#f5f6f8;--card:#fff;--fg:#1d2330;--muted:#6b7280;--line:#e3e6ea;--accent:#2563eb;--accent-fg:#fff;--ok:#16a34a;--bad:#dc2626;--warn:#d97706;--chip:#eef2f7;--code:#f1f3f6;--bar:#93b4f5}
@media (prefers-color-scheme:dark){:root{--bg:#0f1218;--card:#171b23;--fg:#e6e8ec;--muted:#9aa3af;--line:#2a303b;--accent:#3b82f6;--accent-fg:#fff;--ok:#22c55e;--bad:#f87171;--warn:#fbbf24;--chip:#232a35;--code:#11151c;--bar:#2f5bb5}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.app-header{position:sticky;top:0;z-index:5;background:var(--card);border-bottom:1px solid var(--line)}
.app-header-inner{max-width:1440px;margin:0 auto;padding:10px 20px;display:grid;grid-template-columns:minmax(0,1fr) auto auto;align-items:center;gap:8px 16px}
.app-brand{min-width:0;display:flex;gap:6px;flex-wrap:wrap;align-items:baseline}.app-brand h1{font-size:16px;margin:0;overflow-wrap:anywhere}
.app-header nav{display:flex;gap:4px;min-width:0;overflow-x:auto}
.app-header nav button{flex:none;white-space:nowrap;background:transparent;border-color:transparent}
.app-header nav button.on{background:var(--chip);color:var(--accent);border-color:var(--line);font-weight:600}
.app-header nav button:hover{border-color:var(--line)}
.app-header #b-logout{white-space:nowrap;background:transparent}
main{min-width:0;width:100%;padding:20px;max-width:1440px;margin:0 auto}
button,select,input,textarea{font:inherit;color:inherit}
button{background:var(--chip);border:1px solid var(--line);border-radius:6px;padding:5px 10px;cursor:pointer}
button:hover{border-color:var(--accent)}
button.primary{background:var(--accent);color:var(--accent-fg);border-color:var(--accent)}
button.danger{color:var(--bad)}
button:disabled{opacity:.5;cursor:default}
input,select,textarea{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:5px 8px;min-width:0}
textarea{width:100%;font-family:ui-monospace,Consolas,monospace;font-size:12px}
.bar{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:12px}
.card{min-width:0;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
.card h3{margin:0;font-size:15px;display:flex;gap:6px;align-items:center}
.section{margin-bottom:14px}
.section h3{font-size:14px;margin:0 0 8px}
.muted{color:var(--muted)}
.small{font-size:12px}
.dot{width:9px;height:9px;border-radius:50%;display:inline-block;background:var(--muted);flex:none}
.dot.ok{background:var(--ok)}.dot.bad{background:var(--bad)}.dot.warn{background:var(--warn)}
.chips{display:flex;flex-wrap:wrap;gap:4px;margin:6px 0}
.chip{background:var(--chip);border-radius:4px;padding:1px 6px;font-size:12px}
.kv{display:grid;grid-template-columns:auto minmax(0,1fr);gap:2px 10px;font-size:12px;margin:6px 0;overflow-wrap:anywhere}
.kv>span:nth-child(odd){color:var(--muted)}
.actions{display:flex;flex-wrap:wrap;gap:4px;margin-top:8px}
.actions button{font-size:12px;padding:3px 8px}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:flex-start;justify-content:center;padding:24px 8px;z-index:10;overflow:auto}
.dialog{background:var(--card);border-radius:10px;width:min(1200px,100%);padding:14px;border:1px solid var(--line)}
.dialog.narrow{width:min(620px,100%)}
.dialog h2{margin:0 0 10px;font-size:16px;display:flex;justify-content:space-between;align-items:center;gap:8px}
.tablewrap{overflow:auto;max-height:65vh;border:1px solid var(--line);border-radius:6px}
table{border-collapse:collapse;width:100%;font-size:12px}
th,td{padding:4px 8px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap;vertical-align:top}
th{position:sticky;top:0;background:var(--card)}
td.wrap{white-space:normal;word-break:break-all;min-width:180px}
td.num,th.num{text-align:right}
.err{color:var(--bad)}.okc{color:var(--ok)}
a{color:var(--accent);cursor:pointer;text-decoration:none}
.link{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all;background:var(--code);padding:6px;border-radius:6px;margin:4px 0}
.login{max-width:360px;margin:12vh auto}
.toast{position:fixed;right:16px;bottom:16px;background:var(--fg);color:var(--bg);padding:8px 12px;border-radius:6px;z-index:20;max-width:80vw}
label{display:inline-flex;gap:4px;align-items:center}
.field{display:flex;flex-direction:column;gap:3px;margin-bottom:8px}
.field[data-cm][hidden]{display:none}
.row{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px}
.tabs button.on{background:var(--accent);color:var(--accent-fg)}
.meter{height:6px;background:var(--chip);border-radius:3px;min-width:80px}
.meter i{display:block;height:6px;border-radius:3px;background:var(--bar)}
svg text{fill:var(--muted);font-size:10px}
.fleet-summary{display:flex;flex-wrap:wrap;align-items:center;gap:16px;margin-bottom:12px}
.fleet-count{display:flex;align-items:baseline;gap:6px}.fleet-count b{font-size:28px;line-height:1.2}
.fleet-health{flex:1;min-width:200px}.health-track{height:10px;display:flex;overflow:hidden;border-radius:5px;background:var(--chip);margin-bottom:6px}
.health-track i{height:100%}.health-legend{display:flex;flex-wrap:wrap;gap:12px;font-size:12px}
.server-head{flex-wrap:wrap}.server-address{font-weight:normal;overflow-wrap:anywhere;max-width:100%}
.server-metrics{display:flex;align-items:center;gap:16px;padding:12px 0}.memory-dial{width:66px;height:66px;flex:none;border-radius:50%;display:grid;place-items:center;background:conic-gradient(var(--accent) var(--usage),var(--chip) 0)}
.memory-dial>span{width:52px;height:52px;border-radius:50%;background:var(--card);display:grid;place-content:center;text-align:center;font-size:14px;font-weight:600}.memory-dial small{font-size:10px;font-weight:normal;color:var(--muted)}
.metric-values{display:flex;flex:1;flex-wrap:wrap;gap:8px 18px}.metric-values b{display:block;font-size:16px}.metric-values small{color:var(--muted);font-size:11px}
.page-heading{display:flex;align-items:center;justify-content:space-between;gap:8px 16px;flex-wrap:wrap;margin-bottom:12px}.page-heading h2{font-size:21px;margin:0}
.panel-options>summary{cursor:pointer;color:var(--muted);font-size:13px}.panel-options[open]>summary{margin-bottom:8px}.toolbar-options{flex-basis:100%;min-width:0}
.section-divider{border-top:1px solid var(--line);margin-top:10px;padding-top:10px}
.query-fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:8px}.query-fields label{display:grid;gap:4px;min-width:0}.query-fields select{width:100%}
.query-results{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:8px;margin-top:8px}.query-results b{display:block;font-size:18px}.query-results small{display:block;color:var(--muted)}
.result-heading{font-size:14px;margin:12px 0 6px}.settings-save{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.server-details{margin-top:8px}.server-details>summary{cursor:pointer;font-size:12px;color:var(--muted)}
.server-filters{margin:0 0 12px}.server-filters input[type=search]{flex:1;min-width:150px}.server-filters>label{font-size:12px;white-space:nowrap}
.server-filters .small{margin-left:auto}.server-card{display:flex;flex-direction:column;scroll-margin-top:90px}
.server-identity{padding-bottom:8px;border-bottom:1px solid var(--line);margin-bottom:6px}.server-identity .server-address{display:block;margin-top:3px}
.server-identity .chip{margin-left:auto}.server-main-actions{margin-top:auto;padding-top:8px}
.settings-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;align-items:start}
.settings-save{position:sticky;bottom:0;padding:8px 0;background:var(--bg);border-top:1px solid var(--line)}
.result-pages{display:flex;gap:8px;align-items:center;justify-content:flex-end;margin-top:8px}.result-pages[hidden]{display:none}
.cycle-visual{padding:8px 0;border-top:1px solid var(--line)}.cycle-visual .bar{justify-content:space-between}.cycle-visual .meter{height:8px;margin:6px 0}.cycle-visual .meter i{height:8px}
.cycle-amount{font-size:22px;line-height:1.3}.cycle-meta{display:flex;flex-wrap:wrap;gap:5px 12px;margin-top:6px}.cycle-tools{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}.cycle-tools button{padding:3px 8px;font-size:12px}.server-note{margin:6px 0;font-size:12px;color:var(--muted);overflow-wrap:anywhere}
.traffic-chart{margin-bottom:10px;min-width:0}.chart-legend{display:flex;flex-wrap:wrap;gap:12px;align-items:center;font-size:12px}.chart-legend i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:4px}.chart-up{background:var(--accent)}.chart-down{background:var(--bar)}
.chart-readout{min-height:26px;margin:8px 0 4px;font-size:12px;overflow-wrap:anywhere}.chart-layout{display:flex;gap:8px}.chart-scale{width:54px;flex:none;display:flex;flex-direction:column;justify-content:space-between;padding-bottom:24px;font-size:10px;color:var(--muted)}
.chart-scroll{overflow-x:auto;flex:1;min-width:0}.chart-columns{display:flex;height:180px;min-width:100%;border-bottom:1px solid var(--line);background:linear-gradient(to top,transparent calc(50% - 1px),var(--line) 50%,transparent calc(50% + 1px))}
.chart-column{flex:1;min-width:24px;display:flex;flex-direction:column;justify-content:flex-end;align-items:center;padding:0 3px;position:relative;border:0;border-radius:0;background:transparent}.chart-column:hover,.chart-column:focus-visible{background:var(--chip);outline:2px solid var(--accent);outline-offset:-2px}
.chart-stack{height:calc(100% - 24px);width:100%;max-width:42px;display:flex;flex-direction:column;justify-content:flex-end}.chart-stack i{display:block;width:100%;flex:none}.chart-label{height:24px;flex:none;font-size:10px;line-height:24px;white-space:nowrap;color:var(--muted)}
@media (max-width:820px){
 .app-header-inner{grid-template-columns:minmax(0,1fr) auto;gap:6px;padding:8px 10px}
 .app-header nav{grid-column:1/-1;grid-row:2}
 .app-header #b-logout{grid-column:2;grid-row:1;font-size:12px}.app-header nav button{padding:4px 8px}
 .settings-grid{grid-template-columns:minmax(0,1fr);gap:0}
}
@media (max-width:600px){.grid{grid-template-columns:minmax(0,1fr)}main{padding:10px}.page-heading h2{font-size:18px}.query-fields,.query-results{grid-template-columns:repeat(2,minmax(0,1fr))}.chart-column:nth-child(even) .chart-label{visibility:hidden}}
</style>
</head>
<body>
<div id="app"><p class="muted" style="padding:16px">加载中…</p></div>
<script>
(function(){
var $app=document.getElementById('app');
var S={servers:[],status:{},selected:{},cycles:{},me:null,tab:'servers',groupFilter:null,serverSearch:'',serverState:''};
var PROTOS=[['vless','Vless-reality'],['vmess','Vmess-ws(tls)'],['vmess-argo','Vmess-Argo'],['hysteria2','Hysteria2'],['tuic','Tuic5'],['anytls','Anytls']];
function $(id){return document.getElementById(id)}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function api(path,opt){opt=opt||{};var h={'x-sbyg':'1'};if(opt.body!==undefined){h['content-type']='application/json'}
 return fetch(path,{method:opt.method||(opt.body!==undefined?'POST':'GET'),headers:h,body:opt.body!==undefined?JSON.stringify(opt.body):undefined,credentials:'same-origin'})
 .then(function(r){return r.json().catch(function(){return{ok:false,error:'HTTP '+r.status}}).then(function(j){if(r.status===401&&path!=='/api/login'){showLogin();throw new Error(j.error||'未登录')}if(!j.ok){var e=new Error(j.error||('HTTP '+r.status));e.body=j;throw e}return j})})}
function call(id,action,params){return api('/api/servers/'+id+'/call',{body:{action:action,params:params||{}}}).then(function(j){return j.data})}
function toast(msg){var t=document.createElement('div');t.className='toast';t.textContent=msg;document.body.appendChild(t);setTimeout(function(){t.remove()},3500)}
function fmtBytes(n){n=Number(n)||0;var u=['B','KB','MB','GB','TB'],i=0;while(n>=1024&&i<4){n/=1024;i++}return (i?n.toFixed(2):n)+' '+u[i]}
function fmtUp(s){s=s||0;var d=Math.floor(s/86400),h=Math.floor(s%86400/3600);return d?d+'天'+h+'时':h+'时'+Math.floor(s%3600/60)+'分'}
var panelClock=createZonedClock();
function panelZone(){return S.me&&S.me.settings?S.me.settings.tz:8}
function zoneLabel(tz){return typeof tz==='number'?'UTC'+(tz>=0?'+':'')+tz:tz}
function fmtTime(t){if(!t||!Number.isFinite(Number(t)))return '-';return new Date(panelClock.wall(Number(t),panelZone())).toISOString().slice(0,19).replace('T',' ')}
function copy(text){(navigator.clipboard?navigator.clipboard.writeText(text):Promise.reject()).then(function(){toast('已复制')},function(){var t=document.createElement('textarea');t.value=text;document.body.appendChild(t);t.select();document.execCommand('copy');t.remove();toast('已复制')})}
var indexedServers,serverIndex;
function srvById(id){
 if(indexedServers!==S.servers){
  indexedServers=S.servers;
  serverIndex=new Map(indexedServers.map(function(s){return [s.id,s]}));
 }
 return serverIndex.get(id);
}
function val(id){var e=$(id);return e?String(e.value).trim():''}
function checked(id){var e=$(id);return !!(e&&e.checked)}
function modal(title,html,narrow){closeModal();var m=document.createElement('div');m.className='modal';m.id='modal';
 m.innerHTML='<div class="dialog'+(narrow?' narrow':'')+'"><h2><span>'+title+'</span><button data-close="1">关闭</button></h2>'+html+'</div>';
 m.addEventListener('click',function(e){if(e.target===m)closeModal()});document.body.appendChild(m);return m}
function closeModal(){var m=$('modal');if(m)m.remove()}
document.addEventListener('click',function(e){var t=e.target.closest('[data-close]');if(t)closeModal();var c=e.target.closest('[data-copy]');if(c)copy(c.getAttribute('data-copy'))});
document.addEventListener('keydown',function(e){if(e.key==='Escape')closeModal()});
function bind(root,sel,fn){(root||document).querySelectorAll(sel).forEach(function(el){el.addEventListener('click',function(ev){ev.preventDefault();fn(el,ev)})})}
function localInput(t){return new Date(panelClock.wall(t,panelZone())).toISOString().slice(0,16)}
function readDateTime(id){var v=val(id);return v?panelClock.instant(Date.parse(v+'Z'),panelZone(),true):null}
function inputTime(id){var t=readDateTime(id);return Number.isFinite(t)?Math.floor(t/1000):null}
function busy(el,text){el.innerHTML='<p class="muted" style="padding:8px">'+(text||'加载中…')+'</p>'}
function fail(el,e){el.innerHTML='<p class="err" style="padding:8px">'+esc(e.message||e)+'</p>'}
async function parallelReads(items,limit,read){
 var results=new Array(items.length),next=0;
 async function run(){while(next<items.length){var i=next++;results[i]=await read(items[i])}}
 await Promise.all(Array.from({length:Math.min(limit,items.length)},run));
 return results;
}

// ================= IP 归属地（所有出现IP的地方共用）
var GEO={},GEO_PENDING=new Map(),GEO_QUEUE=Promise.resolve();
function flag(cc){return cc&&/^[A-Z]{2}$/.test(cc)?String.fromCodePoint(cc.charCodeAt(0)+127397,cc.charCodeAt(1)+127397)+' ':''}
function geoText(g){if(!g)return '';if(g.local)return '内网/本机';return flag(g.cc)+[g.country,g.region,g.city].filter(function(x,i,a){return x&&a.indexOf(x)===i}).join(' ')}
function geoIsp(g){return g&&!g.local?(g.isp||g.org||'')+(g.as?' · '+String(g.as).split(' ')[0]:''):''}
function geoTags(g){if(!g)return '';var t=[];if(g.mobile)t.push('<span class="chip">移动网络</span>');if(g.hosting)t.push('<span class="chip err" title="机房/服务器IP，通常不是个人设备，可能是节点被转用或泄露">机房IP</span>');if(g.proxy)t.push('<span class="chip err">代理/VPN</span>');if(g.local)t.push('<span class="chip">内网/本机</span>');return t.join(' ')}
// 每批40个与单IP数据源的后端上限一致，重叠查询共享在途请求。
function loadGeo(ips){
 var unique=Array.from(new Set(ips.filter(Boolean))).slice(0,1000);
 var need=unique.filter(function(ip){return !(ip in GEO)&&!GEO_PENDING.has(ip)});
 for(var i=0;i<need.length;i+=40)(function(part){
  var work=GEO_QUEUE.then(function(){return api('/api/geo',{body:{ips:part}})}).then(function(j){
   part.forEach(function(ip){if(j.data&&j.data[ip])GEO[ip]=j.data[ip]});
  }).catch(function(){}).then(function(){part.forEach(function(ip){GEO_PENDING.delete(ip)})});
  part.forEach(function(ip){GEO_PENDING.set(ip,work)});
  GEO_QUEUE=work;
 })(need.slice(i,i+40));
 return Promise.all(unique.map(function(ip){return GEO_PENDING.get(ip)||Promise.resolve()})).then(function(){});
}
function geoSpan(ip){return ip?' <span class="small muted" data-gfor="'+esc(ip)+'"></span>':''}
function geoFill(root){
 var els=(root||document).querySelectorAll('[data-gfor]');if(!els.length)return;
 var ips=Array.prototype.map.call(els,function(e){return e.getAttribute('data-gfor')});
 loadGeo(ips).then(function(){els.forEach(function(e){var g=GEO[e.getAttribute('data-gfor')];if(!g)return;var t=geoText(g),i=geoIsp(g);e.innerHTML=esc(t)+(i?' · '+esc(i):'')+(g.local?'':' '+geoTags(g))})});
}

// ================= 登录
function showLogin(){
 closeModal();
 api('/api/pre').then(function(p){
  document.title=p.title;
  $app.innerHTML='<div class="login card"><h3>'+esc(p.title)+'</h3><p class="muted small">请输入管理密码</p><form id="lf"><div class="field"><input type="password" id="pw" autocomplete="current-password" autofocus></div>'+
  '<div class="field" id="totpf"'+(p.totp?'':' hidden')+'><input id="code" inputmode="numeric" autocomplete="one-time-code" placeholder="二次验证码 (6位)"></div><button class="primary" style="width:100%">登录</button></form><p class="err small" id="lerr"></p></div>';
  $('lf').addEventListener('submit',function(e){e.preventDefault();api('/api/login',{body:{password:$('pw').value,code:val('code')}}).then(boot).catch(function(err){if(err.body&&err.body.needTotp){$('totpf').hidden=false;$('code').focus()}$('lerr').textContent=err.message})});
 }).catch(function(e){$app.innerHTML='<div class="login card err">'+esc(e.message)+'</div>'});
}
function bootError(e){if(/未登录/.test(e&&e.message||''))return;$app.innerHTML='<div class="login card"><h3>面板加载失败</h3><p class="err">'+esc(e&&e.message||String(e))+'</p><p class="small muted">若提示与 DATA_KEY 有关：DATA_KEY 必须以「机密(Secret)」添加并保持原值；以「文本变量」添加时，下次从 Git/wrangler 部署会被删除。恢复原值后刷新即可。</p><button class="primary" id="b-retry">重试</button></div>';$('b-retry').addEventListener('click',function(){location.reload()})}
// 服务器列表与 /api/me 同时请求（原先等 /api/me 返回、渲染完外壳后才开始请求列表）；未登录时预取结果被忽略
var PRE=null;
function boot(){
 PRE=fetch('/api/servers',{headers:{'x-sbyg':'1'},credentials:'same-origin'}).then(function(r){return r.ok?r.json():null}).catch(function(){return null});
 api('/api/me').then(function(j){S.me=j;document.title=j.settings.title;renderShell();go(S.tab)}).catch(function(e){PRE=null;bootError(e)})}

var TABS=[['servers','服务器'],['traffic','流量统计'],['subs','订阅管理'],['audit','审计日志'],['settings','设置']];
function renderShell(){
 $app.innerHTML='<header class="app-header"><div class="app-header-inner"><div class="app-brand"><h1>'+esc(S.me.settings.title)+'</h1><span class="muted small">v'+esc(S.me.version)+'</span></div><nav id="nav" aria-label="主导航">'+
 TABS.map(function(t){return '<button type="button" data-tab="'+t[0]+'">'+t[1]+'</button>'}).join('')+'</nav><button id="b-logout">退出</button></div></header><main id="view"></main>';
 bind($('nav'),'[data-tab]',function(b){go(b.getAttribute('data-tab'))});
 $('b-logout').addEventListener('click',function(){api('/api/logout',{body:{}}).then(showLogin)});
}
function go(tab){S.tab=tab;document.querySelectorAll('#nav [data-tab]').forEach(function(b){var on=b.getAttribute('data-tab')===tab;b.classList.toggle('on',on);if(on)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')});
 ({servers:viewServers,traffic:viewTraffic,subs:viewSubs,audit:viewAudit,settings:viewSettings})[tab]()}

// ================= 服务器
function groupNames(){var g=new Map();S.servers.forEach(function(s){var group=s.group||'';g.set(group,(g.get(group)||0)+1)});return Array.from(g).sort(function(a,b){return a[0]===b[0]?0:a[0]===''?1:b[0]===''?-1:a[0].localeCompare(b[0],'zh-CN')})}
var SERVER_STATES=[['running','运行中','ok'],['stopped','服务停止','warn'],['offline','离线','bad'],['pending','待检测','']];
function serverState(st){return SERVER_STATES[!st?3:st.error?2:st.data&&st.data.active?0:1]}
function serverMatches(s,terms,state){
 if(state&&serverState(S.status[s.id])[0]!==state)return false;
 var text=[s.name,s.host,s.port,s.group,s.note].join(' ').toLowerCase();
 return terms.every(function(term){return text.includes(term)});
}
function viewServers(){
 $('view').innerHTML='<div class="page-heading"><h2>服务器</h2><div class="bar"><button class="primary" id="b-add">添加服务器</button><button id="b-refresh">刷新状态</button><button id="b-upg">检查更新</button></div>'+
 '<details class="panel-options toolbar-options"><summary>管理服务器</summary><div class="bar"><button id="b-groups">分组管理</button><button id="b-batch">批量操作</button><button id="b-io">导入/导出</button><button id="b-resetall" class="danger">一键全部重置参数</button></div></details></div><div id="summary"></div><div id="latest-status" class="small muted" role="status" style="margin-bottom:8px"></div><div id="b-notice"></div>'+
 '<div class="bar tabs" id="gchips" style="margin-bottom:10px"></div>'+
 '<div class="bar server-filters"><input type="search" id="b-search" aria-label="查找服务器" placeholder="查找名称、地址、分组或备注" value="'+esc(S.serverSearch)+'">'+
 '<label>状态 <select id="b-state"><option value="">全部状态</option>'+SERVER_STATES.map(function(entry){return '<option value="'+entry[0]+'">'+entry[1]+'</option>'}).join('')+'</select></label><span class="small muted" id="b-count" role="status"></span></div><div id="grid"></div>';
 $('b-add').addEventListener('click',function(){editServer()});
 $('b-refresh').addEventListener('click',refreshAll);
 $('b-resetall').addEventListener('click',function(){resetDialog(visibleServers(),true)});
 $('b-batch').addEventListener('click',batchDialog);
 $('b-groups').addEventListener('click',groupsDialog);
 $('b-upg').addEventListener('click',function(){upgradeDialog()});
 $('b-state').value=S.serverState;
 $('b-state').addEventListener('change',function(){S.serverState=val('b-state');renderGrid()});
 $('b-search').addEventListener('input',function(){S.serverSearch=val('b-search');scheduleRender()});
 var grid=$('grid'),groups=$('gchips');
 grid.addEventListener('click',function(e){
  var button=e.target.closest('button[data-act]');
  if(button&&grid.contains(button))onAction(button.getAttribute('data-act'),button.getAttribute('data-id'));
 });
 grid.addEventListener('change',function(e){
  if(e.target.matches('input[data-sel]'))S.selected[e.target.getAttribute('data-sel')]=e.target.checked;
 });
 groups.addEventListener('click',function(e){
  var button=e.target.closest('button[data-g]');
  if(!button||!groups.contains(button))return;
  S.groupFilter=button.hasAttribute('data-all')?null:button.getAttribute('data-g');
  renderGrid();
 });
 var nt=[];
 if(S.me&&S.me.weakPassword)nt.push('⚠ 当前面板密码 ADMIN_PASSWORD 少于12位，建议在 Cloudflare 后台改为更长的随机密码，并在「设置 → 安全与审计」开启二次验证。');
 if(S.me&&S.me.secretError)nt.push('⛔ 加密数据无法解密：'+S.me.secretError+'。服务器 Token / TG Token / 二次验证密钥暂不可用（数据未被修改）。请在 Worker 设置中把 DATA_KEY 以「机密(Secret)」恢复为原来的值后刷新；以「文本变量」添加的会在下次 Git/wrangler 部署时被删除。');
 else if(S.me&&!S.me.dataEncrypted)nt.push('⚠ 未设置 DATA_KEY 机密：服务器 Token 以明文保存在 KV 中，能读取 KV 的人即可管理这些服务器。建议在 Worker 设置中添加机密 DATA_KEY（长随机字符串，设置后不要修改），Cron 会自动加密已有数据。');
 if(nt.length)$('b-notice').innerHTML='<div class="card err small" style="margin-bottom:10px">'+nt.map(esc).join('<br>')+'</div>';
 loadLatest().catch(function(){});
 $('b-io').addEventListener('click',ioDialog);
 loadServers();
}
function verCmp(a,b){a=String(a||'').replace(/^v/,'').split(/[.-]/).map(Number);b=String(b||'').replace(/^v/,'').split(/[.-]/).map(Number);for(var i=0;i<Math.max(a.length,b.length);i++){var x=a[i]||0,y=b[i]||0;if(x!==y)return x<y?-1:1}return 0}
function needUpgrade(d){var L=S.latest;return !!(L&&d&&((L.agent&&verCmp(d.agent,L.agent)<0)||(L.script&&d.script_version&&verCmp(d.script_version,L.script)<0)))}
function loadLatest(force){return api('/api/latest'+(force?'?refresh=1':'')).then(function(j){S.latest=j.data;var el=$('latest-status');if(el)el.textContent=j.data.stale?'版本检查暂不可用，当前显示缓存结果，可点击「检查更新」重新检查。':'';scheduleRender();return j.data},function(e){var el=$('latest-status');if(el)el.textContent='版本检查失败：'+e.message+'，可点击「检查更新」重试。';throw e})}
function upgradeHint(s,d){if(!needUpgrade(d))return '';var L=S.latest;return '<div class="bar small" style="margin:8px 0"><span class="err">VPS 脚本 / agent 可升级</span><span class="muted">'+esc(L.script||'')+' · agent '+esc(L.agent||'')+'</span><button data-act="upgrade" data-id="'+esc(s.id)+'">升级服务器</button></div>'}
function visibleServers(){return S.groupFilter==null?S.servers.slice():S.servers.filter(function(s){return (s.group||'')===S.groupFilter})}
function loadServers(){var pre=PRE;PRE=null;
 return (pre?pre.then(function(j){return j&&j.ok?j:api('/api/servers')}):api('/api/servers')).then(function(j){S.servers=j.data;renderGrid();refreshAll()})}
var renderPending=false,renderAllCards=false,changedCards=new Set(),gridCards=new WeakMap();
// 多台服务器的状态陆续返回时合并为一次重绘。页面在后台/隐藏时浏览器暂停 requestAnimationFrame，
// 原先卡片会一直停在「加载中」且之后的重绘全部被跳过；现在同时设定时器，哪个先到就由哪个执行
function scheduleRender(id){
 if(id===undefined)renderAllCards=true;else changedCards.add(id);
 if(renderPending)return;
 renderPending=true;var done=false;
 function run(){
  if(done)return;
  done=true;
  cancelAnimationFrame(frame);
  clearTimeout(timer);
  var all=renderAllCards,ids=changedCards;
  renderPending=false;renderAllCards=false;changedCards=new Set();
  if(all)renderGrid();else refreshCards(ids);
 }
 var frame=requestAnimationFrame(run),timer=setTimeout(run,100);
}
var CARD_FOCUS_ATTRS=['data-act','data-id','data-sel','data-server-details'];
function cardViewState(root){
 var details=new Set(Array.from(root.querySelectorAll('details[data-server-details][open]'),function(el){return el.getAttribute('data-server-details')}));
 var focused=document.activeElement;
 return {details:details,focus:focused&&root.contains(focused)?CARD_FOCUS_ATTRS.map(function(k){return focused.getAttribute(k)}):null};
}
function restoreCardView(root,state){
 root.querySelectorAll('details[data-server-details]').forEach(function(el){el.open=state.details.has(el.getAttribute('data-server-details'))});
 if(!state.focus)return;
 var focus=Array.from(root.querySelectorAll('[data-act],input[data-sel],[data-server-details]>summary')).find(function(el){
  return CARD_FOCUS_ATTRS.every(function(k,i){return el.getAttribute(k)===state.focus[i]});
 });
 if(focus)focus.focus({preventScroll:true});
}
function refreshCards(ids){
 var grid=$('grid');if(!grid)return;
 var cards=gridCards.get(grid);
 if(!cards){renderGrid();return}
 if(S.serverState){
  var terms=S.serverSearch.toLowerCase().split(/\\s+/).filter(Boolean);
  var membershipChanged=Array.from(ids).some(function(id){
   var s=srvById(id),matches=!!s&&(S.groupFilter==null||(s.group||'')===S.groupFilter)&&serverMatches(s,terms,S.serverState);
   return cards.has(id)!==matches;
  });
  if(membershipChanged){renderGrid();return}
 }
 ids.forEach(function(id){
  var card=cards.get(id),s=srvById(id);
  if(!card||!s)return;
  var state=cardViewState(card),template=document.createElement('template');
  template.innerHTML=cardHtml(s);
  var updated=template.content.firstElementChild;
  card.replaceWith(updated);
  cards.set(id,updated);
  restoreCardView(updated,state);
 });
 updateSummary();
}
function renderGrid(){
 var g=$('grid');if(!g)return;
 var state=cardViewState(g);
 var groups=groupNames();
 if(S.groupFilter!=null&&!groups.some(function(x){return x[0]===S.groupFilter}))S.groupFilter=null;
 $('gchips').innerHTML=groups.length>1||(groups[0]&&groups[0][0])?'<button data-g="" data-all'+(S.groupFilter==null?' class="on"':'')+'>全部 ('+S.servers.length+')</button>'+groups.map(function(x){return '<button data-g="'+esc(x[0])+'"'+(S.groupFilter===x[0]?' class="on"':'')+'>'+esc(x[0]||'未分组')+' ('+x[1]+')</button>'}).join(''):'';
 var scope=visibleServers(),terms=S.serverSearch.toLowerCase().split(/\\s+/).filter(Boolean);
 var list=scope.filter(function(s){return serverMatches(s,terms,S.serverState)});
 $('b-count').textContent=terms.length||S.serverState?'显示 '+list.length+' / '+scope.length+' 台':'';
 if(!S.servers.length)g.innerHTML='<div class="card muted">还没有服务器。在 VPS 运行 <b>sb</b>，选择 <b>19 → 2</b> 获取对接信息，然后点击「添加服务器」。</div>';
 else if(!list.length)g.innerHTML='<div class="card muted">没有符合查询条件的服务器。</div>';
 else if(S.groupFilter==null&&groups.length>1){
  var results=new Map();
  list.forEach(function(s){var name=s.group||'';if(!results.has(name))results.set(name,[]);results.get(name).push(s)});
  g.innerHTML=groups.map(function(x){var ss=results.get(x[0]);return ss?'<div class="section"><h3>'+esc(x[0]||'未分组')+' <span class="muted small">'+ss.length+' 台</span></h3><div class="grid">'+ss.map(cardHtml).join('')+'</div></div>':''}).join('');
 }else g.innerHTML='<div class="grid">'+list.map(cardHtml).join('')+'</div>';
 gridCards.set(g,new Map(Array.from(g.querySelectorAll('[data-server-card]'),function(card){return [card.getAttribute('data-server-card'),card]})));
 restoreCardView(g,state);
 updateSummary();
}
function updateSummary(){
 var el=$('summary');if(!el)return;var list=visibleServers(),counts=[0,0,0,0];
 list.forEach(function(s){counts[SERVER_STATES.indexOf(serverState(S.status[s.id]))]++});
 var labels=SERVER_STATES.map(function(state){return state[1]}),colors=['var(--ok)','var(--warn)','var(--bad)','var(--muted)'];
 el.innerHTML='<div class="card fleet-summary"><div class="fleet-count"><b>'+list.length+'</b><span class="muted small">台服务器</span></div><div class="fleet-health"><div class="health-track" role="img" aria-label="'+esc(counts.map(function(n,i){return labels[i]+' '+n+' 台'}).join('，'))+'">'+counts.map(function(n,i){return n?'<i style="width:'+(n/Math.max(1,list.length)*100)+'%;background:'+colors[i]+'"></i>':''}).join('')+'</div><div class="health-legend">'+counts.map(function(n,i){return '<span><i class="dot" style="background:'+colors[i]+'"></i> '+labels[i]+' <b>'+n+'</b></span>'}).join('')+'</div></div></div>';
}
var PERM_NAMES={read:'只读',links:'节点链接',manage:'管理',upgrade:'远程升级'};
function permissionText(perms){return Array.isArray(perms)?esc(perms.map(function(p){return Object.hasOwn(PERM_NAMES,p)?PERM_NAMES[p]:p}).join('、')):'-'}
function cycleDate(t,tz){
 return Number.isFinite(t)?new Date(panelClock.wall(t,tz==null?panelZone():tz)).toISOString().slice(0,10):'—';
}
function cycleTools(s,details){return '<div class="cycle-tools">'+(details?'<button data-act="cycletraffic" data-id="'+esc(s.id)+'">查看明细</button>':'')+'<button data-act="cycleedit" data-id="'+esc(s.id)+'">设置流量周期</button></div>'}
function serverMetrics(d){
 var mem=d.mem||{},total=Number(mem.MemTotal),available=Number(mem.MemAvailable),hasMem=Number.isFinite(total)&&total>0&&mem.MemAvailable!=null&&Number.isFinite(available);
 var used=hasMem?Math.max(0,Math.min(total,total-available)):0,pct=hasMem?Math.round(used/total*100):null;
 return '<div class="server-metrics"><div class="memory-dial" style="--usage:'+(pct||0)+'%" role="img" aria-label="'+esc(hasMem?'内存使用 '+pct+'%，'+fmtBytes(used)+' / '+fmtBytes(total):'内存数据不可用')+'"><span>'+(hasMem?pct+'%':'—')+'<small>内存</small></span></div><div class="metric-values"><div><b>'+esc(fmtUp(d.uptime))+'</b><small>运行时间</small></div><div><b>'+esc(d.load&&d.load[0]!=null?d.load[0]:'—')+'</b><small>1 分钟负载</small></div></div></div>';
}
function cycleVisual(s,status){
 var c=S.cycles[s.id];if(!s.cycle||s.cycle.mode==='off')return '<div class="cycle-visual small muted">尚未设置流量周期'+cycleTools(s,false)+'</div>';
 var title=s.cycle.mode==='month'?'本月流量':'本周期流量';
 if(!c)return '<div class="cycle-visual small muted">'+title+'计算中…'+cycleTools(s,false)+'</div>';
 if(c.error)return '<div class="cycle-visual"><div class="err small">'+esc(c.error)+'</div>'+cycleTools(s,false)+'</div>';
 var cur=c.cur;if(!cur||cur.available===false)return '<div class="cycle-visual"><div class="small muted">'+title+'暂无可用数据'+(status&&status.traffic&&status.traffic.enabled===false?'，请开启流量统计':'')+'</div>'+cycleTools(s,false)+'</div>';
 var pct=Number(cur.pct),hasPct=cur.pct!=null&&Number.isFinite(pct),warn=hasPct&&pct>=s.cycle.alertPct,quota=Number(cur.quota)||0,used=Number(cur.used)||0;
 var count={both:'上行 + 下行',up:'仅上行',down:'仅下行',max:'上下行较大值'}[s.cycle.count]||'上行 + 下行',fallback=s.cycle.source!=='proxy'&&cur.source==='proxy';
 return '<div class="cycle-visual"><div class="bar small"><b>'+title+'</b>'+(hasPct?'<b class="'+(warn?'err':'')+'">'+esc(pct)+'%</b>':'<span class="muted">未设配额</span>')+'</div><div><b class="cycle-amount">'+fmtBytes(used)+'</b>'+(quota?' <span class="small muted">/ '+fmtBytes(quota)+'</span>':'')+'</div>'+
 (hasPct?'<div class="meter" role="meter" aria-label="本周期配额使用率" aria-valuemin="0" aria-valuemax="100" aria-valuenow="'+Math.max(0,Math.min(100,pct))+'" aria-valuetext="'+esc(pct+'%')+'"><i style="width:'+Math.max(0,Math.min(100,pct))+'%;background:var(--'+(warn?'bad':'accent')+')"></i></div>':'')+
 '<div class="bar small"><span class="'+(used>quota&&quota?'err':'muted')+'">'+(quota?(used>quota?'超额 '+fmtBytes(used-quota):'剩余 '+fmtBytes(quota-used)):'按实际用量统计')+'</span><span class="muted">'+cycleDate(cur.end,c.tz)+' 重置</span></div><div class="cycle-meta small muted"><span>'+cycleDate(cur.start,c.tz)+' ~ '+cycleDate(cur.end-1,c.tz)+'</span><span>'+(cur.source==='nic'?'网卡':'代理')+' · '+count+'</span></div>'+
 (fallback?'<div class="small err">网卡数据不可用，当前使用代理流量</div>':'')+
 (cur.partial?'<div class="small err">网卡从 '+esc(String(cur.since).slice(0,10))+' 开始记录，账期用量可能不完整</div>':'')+cycleTools(s,true)+'</div>';
}
function cycleHtml(s){
 var c=S.cycles[s.id];if(!s.cycle||s.cycle.mode==='off')return '';
 if(!c)return '<span>周期</span><span class="muted">计算中…</span>';
 if(c.error)return '<span>周期</span><span class="err">'+esc(c.error)+'</span>';
 var prev=c.prev;if(!prev)return '';
 return '<span>上周期</span><span>'+cycleDate(prev.start,c.tz)+' ~ '+cycleDate(prev.end-1,c.tz)+' · '+(prev.available===false?'暂无可用数据':fmtBytes(prev.used)+(prev.quota?' / '+fmtBytes(prev.quota):''))+'</span>';
}
function coreApiDetails(d){
 var flags=d&&d.core_apis;
 if(!flags||typeof flags.clash_configured!=='boolean'||typeof flags.native_configured!=='boolean')return '';
 var clash=flags.clash_configured?(d.traffic&&d.traffic.enabled?'sbagent 采集已配置':'已配置'):'未配置';
 var native=flags.native_configured?'已配置':'未配置';
 var parts=['Clash API '+clash,'原生 gRPC API '+native],f=d.core_features;
 var labels={'ikev2-client':'IKEv2 客户端','ikev2-server':'IKEv2 服务端','ikev2-dns':'IKEv2 DNS','masque-client':'MASQUE 客户端','masque-static':'其中静态地址','tailscale':'Tailscale','wg-tagged':'WireGuard 已命名对端','wg-legacy':'WireGuard 旧路由','ts-custom':'Tailscale 自定义连接','masque-legacy':'MASQUE 旧字段'};
 if(f)Object.keys(labels).forEach(function(k){
  if(Number.isSafeInteger(f[k])&&f[k]>0)parts.push(labels[k]+' ×'+f[k]);
 });
 return parts.join(' · ');
}
function collectionHtml(d,range,compact){
 var c=d&&d.collection;
 if(!c||c.version!==1)return '<div class="small muted">采集状态未知，agent 未提供采集记录</div>';
 function at(t){return Number.isFinite(t)&&t>0?fmtTime(t*1000):'未知'}
 var gaps=(Array.isArray(c.gaps)?c.gaps:[]).filter(function(g){return g&&Number.isFinite(g.start)&&(!range||g.start<range[1]&&(g.end==null||g.end>=range[0]))});
 var latest=gaps.slice(compact?-1:-32),lines=[];
 lines.push('<div class="small '+(c.paused?'err':'muted')+'">'+(c.paused?'采集暂停，自 '+esc(at(c.pause_since)):c.running===false?'当前采集服务状态未知':'采集服务运行中')+' · 最后成功入账 '+esc(c.last_commit?at(c.last_commit):'暂无记录')+(compact?'（'+esc(zoneLabel(panelZone()))+'）':'')+'</div>');
 if(c.proxy_unavailable_since)lines.push('<div class="small err">代理采集源不可用，自 '+esc(at(c.proxy_unavailable_since))+'</div>');
 latest.forEach(function(g){lines.push('<div class="small '+(g.end==null?'err':'muted')+'">'+(g.source==='proxy'?'代理采集缺口 ':g.end==null?'暂停区间 ':'已恢复区间 ')+esc(at(g.start))+' ～ '+esc(g.end==null?'至今':at(g.end))+' · '+(g.precision==='estimated'?'累计计数补差，小时分布及连接归属为估算':g.precision==='unknown'?g.source==='proxy'?'代理累计差额未知':'重启前后的累计差额未知':'等待恢复后补差')+'</div>')});
 if(c.truncated&&!compact)lines.push('<div class="small muted">仅保留最近 32 段采集缺口，更早的完整性未知</div>');
 if(!compact&&range&&(!Number.isFinite(c.history_since)||range[0]<c.history_since))lines.push('<div class="small muted">'+(Number.isFinite(c.history_since)?'采集缺口记录从 '+esc(at(c.history_since))+' 开始，更早的完整性未知':'采集缺口历史起点未知')+'</div>');
 if(c.persisted===false)lines.push('<div class="small err">采集状态尚未持久化，重启后记录可能缺失</div>');
 if(c.error&&!c.paused&&!c.proxy_unavailable_since)lines.push('<div class="small err">采集异常，请检查服务器本地状态</div>');
 return lines.join('');
}
function trafficPrecision(c,start,end,source){
 if(!c||c.version!==1)return 'unknown';
 var precision=!Number.isFinite(c.history_since)||start<c.history_since?'unknown':'';
 if(c.truncated&&(!(c.gaps||[]).length||start<c.gaps[0].start))precision='unknown';
 (c.gaps||[]).forEach(function(g){
  if(source==='nic'&&g.source==='proxy')return;
  if(g.start<end&&(g.end==null||g.end>=start))precision=g.precision==='estimated'&&precision!=='unknown'?'estimated':'unknown';
 });
 return precision;
}
function cardHtml(s){
 var st=S.status[s.id],d=st&&st.data,state=serverState(st),body='';
 if(!st){body='<div class="muted small">加载中…</div>'+cycleTools(s,false)}
 else if(st.error){body='<div class="err small">'+esc(st.error)+'</div>'+cycleTools(s,false)}
 else{
  var tr=d.traffic||{},ap=d.api||{},coreApis=coreApiDetails(d);
  body='<div class="chips"><span class="chip">内核 '+esc(d.version||'未知')+'</span><span class="chip '+(tr.enabled?'okc':'')+'">流量统计 '+(tr.enabled?'开启':'关闭')+'</span></div>'+collectionHtml(tr,null,true)+upgradeHint(s,d)+serverMetrics(d)+cycleVisual(s,d)+
  '<details class="server-details" data-server-details="'+esc(s.id)+'"><summary data-server-details="'+esc(s.id)+'">系统与服务详情</summary><div class="kv"><span>系统</span><span>'+esc(d.os||'-')+' / '+esc(d.hostname)+'</span>'+
  '<span>内核</span><span>sing-box '+esc(d.version||'-')+(d.active?'':' <b class="err">未运行</b>')+(S.latest&&!S.latest.stale&&needCore(d,S.latest.core)?' <span class="chip">有新内核 '+esc(S.latest.core)+'</span>':'')+'</span>'+
  (coreApis?'<span>内核接口与端点配置</span><span>'+esc(coreApis)+'</span>':'')+
  '<span>版本</span><span>脚本 '+esc(d.script_version||'-')+' · agent '+esc(d.agent)+'</span>'+
  '<span>IP</span><span>'+esc(d.server_ip||'-')+'</span>'+
  '<span>入站协议</span><span>'+esc((d.inbounds||[]).map(function(i){return i.name+' :'+i.port}).join('、')||'—')+'</span>'+
  '<span>运行</span><span>'+fmtUp(d.uptime)+'，负载 '+esc((d.load||[]).join(' '))+(d.mem&&d.mem.MemTotal?'，内存 '+fmtBytes(d.mem.MemTotal-d.mem.MemAvailable)+'/'+fmtBytes(d.mem.MemTotal):'')+'</span>'+
  '<span>日志</span><span>'+(d.log&&d.log.enabled?'已开启 '+fmtBytes(d.log.size)+(d.log.archives?'（归档'+d.log.archives+'份）':''):'<span class="err">未开启</span>')+'</span>'+
  '<span>流量</span><span>'+(tr.enabled?'统计中 '+fmtBytes(tr.db_size):'<span class="muted">未开启</span>')+'</span>'+cycleHtml(s)+
  '<span>API权限</span><span>'+permissionText(ap.perms)+(ap.allow&&ap.allow.length?' · IP白名单':'')+'</span>'+
  '<span>重置（服务器时间）</span><span>'+(d.last_reset?esc(d.last_reset.time)+' ('+esc((d.last_reset.items||[]).join(','))+')':'从未')+(d.schedule?' · 已设定时':'')+(d.leak&&d.leak.enabled?' · 泄露检测':'')+'</span>'+
  (d.argo&&(d.argo.temp||d.argo.fixed)?'<span>Argo</span><span>'+esc(d.argo.fixed||d.argo.temp)+'</span>':'')+'</div></details>';
 }
 var b=function(act,label,cls){return '<button data-act="'+act+'" data-id="'+esc(s.id)+'"'+(cls?' class="'+cls+'"':'')+'>'+label+'</button>'};
 return '<div class="card server-card" data-server-card="'+esc(s.id)+'"><div class="server-identity"><h3 class="server-head"><input type="checkbox" aria-label="选择 '+esc(s.name)+'" data-sel="'+esc(s.id)+'"'+(S.selected[s.id]?' checked':'')+'>'+esc(s.name)+
 '<span class="chip"><span class="dot '+state[2]+'"></span> '+state[1]+'</span></h3>'+
 '<span class="muted small server-address">'+esc(s.host)+':'+esc(s.port)+(s.group?' · '+esc(s.group):'')+(st&&st.ms?' · '+esc(st.ms)+'ms':'')+'</span></div>'+(s.note?'<p class="server-note">'+esc(s.note)+'</p>':'')+body+
 '<div class="actions server-main-actions">'+b('traffic','查流量','primary')+b('logs','访问日志')+b('links','节点链接')+'</div>'+
 '<details class="server-details section-divider" data-server-details="ops:'+esc(s.id)+'"><summary data-server-details="ops:'+esc(s.id)+'">详细查询与管理</summary>'+
 '<div class="actions">'+b('stats','IP统计')+b('peers','在线IP')+b('apilog','API日志')+b('diagnose','接入诊断')+'</div>'+
 '<div class="actions">'+b('edit','编辑服务器')+b('settings','日志/流量/定时')+b('refresh','刷新')+b('restart','重启')+b('reset','重置参数','danger')+b('del','删除','danger')+'</div></details></div>';
}
var serverRefreshSeq={},fleetRefreshSeq=0;
function refreshOne(id, keepCycle){var t0=Date.now(),s=srvById(id),seq=(serverRefreshSeq[id]||0)+1;
 if(!s)return Promise.resolve();serverRefreshSeq[id]=seq;
 function current(){var latest=srvById(id);return serverRefreshSeq[id]===seq&&latest&&JSON.stringify([latest.host,latest.port,latest.path,latest.cycle])===JSON.stringify([s.host,s.port,s.path,s.cycle])}
 if(!keepCycle)delete S.cycles[id];
 return call(id,'status').then(function(d){if(!current())return;S.status[id]={data:d,ms:Date.now()-t0};scheduleRender(id);
  if(!keepCycle&&s.cycle&&s.cycle.mode!=='off')return api('/api/servers/'+id+'/cycle',{body:{}}).then(function(j){
   if(current()){S.cycles[id]=j.data;scheduleRender(id)}
  },function(e){if(current()){S.cycles[id]={error:e.message};scheduleRender(id)}});
 },function(e){if(current()){S.status[id]={error:e.message};scheduleRender(id)}})}
function refreshAll(){
 var seq=++fleetRefreshSeq,list=visibleServers(),button=$('b-refresh');
 if(button){button.disabled=true;button.textContent='刷新中…'}
 return parallelReads(list,6,function(s){if(seq===fleetRefreshSeq&&S.tab==='servers')return refreshOne(s.id)}).finally(function(){
  if(button&&seq===fleetRefreshSeq){button.disabled=false;button.textContent='刷新状态'}
 });
}
function onAction(act,id){
 var s=srvById(id);
 if(act==='refresh')return refreshOne(id);
 if(act==='diagnose')return diagnoseDialog(s);
 if(act==='edit')return editServer(s);
 if(act==='cycleedit')return editServer(s,true);
 if(act==='cycletraffic'){S.trafficPreset={scope:'s:'+id,range:'cycle',group:'day',sort:'bytes',limit:200,split:false};return go('traffic')}
 if(act==='del'){if(confirm('删除服务器「'+s.name+'」？(仅从面板移除，不影响VPS)'))api('/api/servers/'+id,{method:'DELETE'}).then(loadServers).catch(function(e){toast(e.message)});return}
 if(act==='restart'){if(confirm('重启「'+s.name+'」的 Sing-box？'))call(id,'restart').then(function(d){toast(d.active?'重启成功':'重启后未运行，请检查');refreshOne(id)}).catch(function(e){toast(e.message)});return}
 if(act==='traffic'){S.trafficScope='s:'+id;return go('traffic')}
 if(act==='reset')return resetDialog([s]);
 if(act==='upgrade')return upgradeDialog([id]);
 var f={logs:logsDialog,stats:statsDialog,peers:peersDialog,links:linksDialog,settings:settingsDialog,apilog:apilogDialog}[act];if(f)f(s);
}
function diagnoseDialog(s){
 modal('接入诊断','<p class="muted" id="d-status">正在测试已保存的这一台服务器…</p><div id="d-stages"></div><button id="d-copy" disabled>复制脱敏摘要</button>',true);
 var root=$('d-stages'),status=$('d-status'),copy=$('d-copy');
 return api('/api/servers/'+s.id+'/diagnose',{body:{}}).then(function(j){
  status.textContent='诊断完成';var data=j.data;
  root.innerHTML=data.stages.map(function(x){return '<div class="section"><b>'+esc(x.label)+' · '+esc({pass:'已确认',warn:'需处理',unknown:'未知',pending:'未执行'}[x.state]||'未知')+'</b><div>'+esc(x.detail)+'</div><p class="small muted">下一步 '+esc(x.next)+'</p></div>'}).join('');
  copy.disabled=false;copy.addEventListener('click',function(){navigator.clipboard.writeText(data.summary).then(function(){toast('已复制脱敏摘要')},function(){toast('复制失败，请重试')})});
 },function(){status.textContent='诊断请求未完成，请确认面板登录状态后重试'});
}
function editServer(s,focusCycle){
 s=s||{cycle:{mode:'off'}};var c=s.cycle||{mode:'off'};
 modal(s.id?'编辑服务器':'添加服务器',
 (s.id?'':'<div class="field"><span class="small muted">粘贴VPS上 sb → 19 → 2 输出的对接JSON，自动填写</span><textarea id="f-json" rows="3"></textarea></div>')+
 '<div class="row"><div class="field"><span class="small muted">名称</span><input id="f-name" value="'+esc(s.name||'')+'"></div>'+
 '<div class="field"><span class="small muted">分组（可新建）</span><input id="f-group" list="f-groups" value="'+esc(s.group||'')+'"><datalist id="f-groups">'+groupNames().filter(function(x){return x[0]}).map(function(x){return '<option value="'+esc(x[0])+'">'}).join('')+'</datalist></div>'+
 '<div class="field"><span class="small muted">服务器IP或域名</span><input id="f-host" value="'+esc(s.host||'')+'"></div>'+
 '<div class="field"><span class="small muted">API端口</span><input id="f-port" type="number" value="'+esc(s.port||'')+'"></div>'+
 '<div class="field"><span class="small muted">API路径</span><input id="f-path" value="'+esc(s.path||'/api')+'"></div></div>'+
 '<div class="field"><span class="small muted">Token'+(s.id?' (留空表示不修改)':'')+'</span><input id="f-token" type="password" autocomplete="off"></div>'+
 '<div class="field"><span class="small muted">备注</span><input id="f-note" value="'+esc(s.note||'')+'"></div>'+
 '<div class="section card"><h3>流量周期与配额</h3><div class="row"><div class="field"><span class="small muted">周期</span><select id="f-cm"><option value="off">不启用</option><option value="month">每月固定日重置</option><option value="days">固定天数为一个周期</option></select></div>'+
 '<div class="field" data-cm="month"><span class="small muted">每月重置日（1-31，月份没有该日时取月末）</span><input id="f-cday" type="number" min="1" max="31" step="1" value="'+esc(c.day||1)+'"></div>'+
 '<div class="field" data-cm="days"><span class="small muted">周期起始日期</span><input id="f-cstart" type="date" value="'+esc(c.start||fmtTime(Date.now()).slice(0,8)+'01')+'"></div>'+
 '<div class="field" data-cm="days"><span class="small muted">每个周期天数</span><input id="f-clen" type="number" min="1" max="366" step="1" value="'+esc(c.len||30)+'"></div>'+
 '<div class="field" data-cm="on"><span class="small muted">流量配额 GB（0 不限）</span><input id="f-cq" type="number" min="0" max="1000000" step="any" value="'+esc(c.quotaGB||0)+'"></div>'+
 '<div class="field" data-cm="on"><span class="small muted">达到配额百分之几时告警</span><input id="f-ca" type="number" min="1" max="100" step="1" value="'+esc(c.alertPct||90)+'"></div>'+
 '<div class="field" data-cm="on"><span class="small muted">计算方式</span><select id="f-cc"><option value="both">上行+下行</option><option value="up">仅上行(出站)</option><option value="down">仅下行(入站)</option><option value="max">取上下行较大值</option></select></div>'+
 '<div class="field" data-cm="on"><span class="small muted">数据来源</span><select id="f-cs"><option value="nic">网卡总流量（与运营商计费接近）</option><option value="proxy">代理流量（sing-box）</option></select></div></div>'+
 '<p class="small muted" data-cm="days">例：起始 2026-11-01、周期 30 天 → 11-01~11-30 为一个周期，12-01 重新计算。时间按「设置」中的时区。</p></div>'+
 '<div class="bar"><button class="primary" id="f-save">保存并测试</button><span class="err small" id="f-err"></span></div>',true);
 $('f-cm').value=c.mode||'off';$('f-cc').value=c.count||'both';$('f-cs').value=c.source||'nic';
 function cm(){var m=val('f-cm');document.querySelectorAll('[data-cm]').forEach(function(el){var k=el.getAttribute('data-cm');el.hidden=!(k===m||(k==='on'&&m!=='off'))})}
 $('f-cm').addEventListener('change',cm);cm();
 if(focusCycle){$('f-cm').focus();$('f-cm').scrollIntoView({block:'center'})}
 var js=$('f-json');
 if(js)js.addEventListener('input',function(){try{var o=JSON.parse(js.value);['name','host','port','path','token'].forEach(function(k){if(o[k]!=null)$('f-'+k).value=o[k]})}catch(e){}});
 $('f-save').addEventListener('click',function(){
  var cycle={mode:val('f-cm'),day:Number(val('f-cday')),start:val('f-cstart'),len:Number(val('f-clen')),quotaGB:Number(val('f-cq')),alertPct:Number(val('f-ca')),count:val('f-cc'),source:val('f-cs')};
  var body={id:s.id,name:val('f-name'),group:val('f-group'),host:val('f-host'),port:val('f-port'),path:val('f-path'),token:val('f-token'),note:val('f-note'),cycle:cycle};
  var saveButton=$('f-save'),saveError=$('f-err');saveButton.disabled=true;saveError.textContent='';
  api('/api/servers',{body:body}).then(function(j){S.servers=j.data;var ns=s.id?srvById(s.id):S.servers[S.servers.length-1];renderGrid();return diagnoseDialog(ns).then(function(){return refreshOne(ns.id)})})
  .catch(function(e){saveError.textContent=e.message}).finally(function(){saveButton.disabled=false});
 });
}
// ---------- 升级 sing-box-yg（脚本 sb.sh 与 sbagent）与 sing-box 内核
function coreOf(d){return d&&d.version?String(d.version).trim():''}
function coreOrder(current,target){
 if(!CORE_RE.test(current||'')||!CORE_RE.test(target||''))return null;
 return Math.sign(cmpKey(coreKey(current),coreKey(target)));
}
function needCore(d,target){return coreOrder(coreOf(d),target)===-1}
function crossesCoreTemplate(current,target){
 return CORE_RE.test(current||'')&&CORE_RE.test(target||'')&&current.startsWith('1.10.')!==target.startsWith('1.10.');
}
function coreMigrationTip(features,target){
 if(!features||!CORE_RE.test(target||''))return '';
 var newer=coreOrder(target,'1.15.0-beta.5')>=0, tips=[];
 function has(k){return Number.isSafeInteger(features[k])&&features[k]>0}
 if(newer&&has('wg-legacy'))tips.push('allowed_ips 已弃用，YG 默认单对端可随新版 agent 换核迁移，自定义路由需手动检查');
 if(newer&&has('masque-legacy'))tips.push('请将 capsule_include_context_id 改为 disable_capsule_context_id 并反转布尔值');
 if(!newer&&has('wg-tagged'))tips.push('目标版本不支持 WireGuard 对端标签');
 if(!newer&&has('ts-custom'))tips.push('请核对目标版本的 Tailscale DERP 和拨号配置');
 return tips.length?'<div class="small err">'+esc(tips.join('。'))+'</div>':'';
}
function coreDiffHtml(current,target,online){
 var order=coreOrder(current,target);
 if(order===null)return '<span class="muted">版本待确认</span>';
 if(order===0)return '<span class="okc">版本相同</span>';
 var up=order<0,lo=up?current:target,hi=up?target:current;
 var notes=Object.assign({},online||{},{"1.14.11":"常规修复和改进，上游未列出具体项目。","1.15.0-beta.5":"WireGuard 支持按 peer 选对端，allowed_ips 已弃用。Tailscale 支持按引用选出口及自定义 DERP。MASQUE 服务端增加用户路由授权，客户端改用 disable_capsule_context_id。OpenConnect 新增 F5 SAML，Tailcat 的 DERP 配置有变化。","1.15.0-beta.6":"常规修复和改进，上游未列出具体项目。","1.14.9":"iOS 和 tvOS 商店版限制 tun.loopback_address，另有常规修复。","1.14.10":"移除 CCM、OCM 服务，停止提供 32 位桌面客户端。使用这些服务的配置需先迁移。","1.15.0-alpha.17":"Tailscale 依赖更新至 1.106.3。","1.15.0-alpha.18":"支持 Tailscale 端点重新认证，无需先退出登录。","1.15.0-beta.1":"新增 IKEv2 客户端、服务端和 DNS，MASQUE 客户端支持静态隧道地址。","1.15.0-beta.2":"新增 SSTP、VPN 用户独立地址池、网关 MAC 匹配和 TLS 乱序分片，支持 CIDR 绑定地址，推出原生 Windows 客户端。","1.15.0-beta.3":"常规修复和改进，上游未列出具体项目。","1.15.0-beta.4":"新增 HTTP/2、HTTP/3 连接轮换、WireGuard 和 Tailscale 协议识别及 resolve 的 route_only。NaiveProxy 接收窗口设置有变化，quic_session_receive_window 已弃用。"});
 var versions=Object.keys(notes).filter(function(v){
  if(!CORE_RE.test(v)||typeof notes[v]!=='string'||coreOrder(v,lo)!==1||coreOrder(v,hi)===1)return false;
  var prefix=v.split('-')[0]+'-';
  return !v.includes('-')||current.startsWith(prefix)||target.startsWith(prefix);
 }).sort(function(a,b){return coreOrder(b,a)}).slice(0,10);
 var base='https://github.com/SagerNet/sing-box/';
 var tip=up?'升级区间':'回退区间，较新配置可能不兼容';
 if(crossesCoreTemplate(current,target))tip+=' · 跨越 1.10 边界将切换配置模板';
 if(!online||!Object.keys(online).length)tip+=' · 仅内置摘要';
 var body=versions.map(function(v){return '<p><b>'+esc(v)+'</b> '+esc(notes[v])+'</p>'}).join('');
 if(!notes[target])body='<p>目标版本摘要暂缺，请查看官方说明。</p>'+body;
 else if(!up)body='<p>目标版说明 · '+esc(notes[target])+'</p>'+body;
 return '<details><summary>'+(up?'升级':'降级')+' → '+esc(target)+(target.includes('-')?'（测试版）':'（正式版）')+'</summary>'+
  '<div style="white-space:normal;min-width:16em;max-width:34em;overflow-wrap:anywhere">'+
  '<p class="small muted">'+tip+' · 近期记录，可能不完整</p>'+body+
  '<a target="_blank" rel="noopener noreferrer" href="'+base+'releases/tag/v'+target+'">目标版本说明</a> · '+
  '<a target="_blank" rel="noopener noreferrer" href="'+base+'compare/v'+lo+'...v'+hi+'">官方代码差异</a></div></details>';
}
function upgradeErrorText(msg){
 if(/未知操作/.test(msg))return 'agent 版本过旧，请在 VPS 上运行 sb 选择 7 升级脚本';
 if(/权限不足.*\\bupgrade\\b/.test(msg))return '该服务器未允许远程升级。可在 VPS 上运行 sb → 19 → 6 选择 4';
 if(/HTTP Error (429|502|503|504)\\b|Backend\\.max_conn reached/.test(msg))return '下载源暂时繁忙，请稍后重试。'+msg;
 if(/下载源暂时繁忙/.test(msg))return msg+'。请稍后重试。';
 return msg;
}
function scriptUpgradeComplete(d,target){return !!(d&&target&&d.agent===target.agent&&(!target.script||d.script_version===target.script))}
function releaseNotesHtml(preset){
 var L=S.latest||{},list=preset?S.servers.filter(function(s){return preset.indexOf(s.id)>=0}):S.servers;
 var versions=list.map(function(s){var st=S.status[s.id];return st&&st.data&&st.data.script_version}).filter(function(v){return /^v?\\d+(?:\\.\\d+){1,3}$/.test(String(v||''))});
 if(!versions.length||!Array.isArray(L.releases))return '';
 versions.sort(verCmp);var current=versions[0],mixed=versions.some(function(v){return verCmp(v,current)!==0});
 var releases=L.releases.filter(function(r){return r&&/^v?\\d+(?:\\.\\d+){1,3}$/.test(String(r.version||''))&&verCmp(r.version,current)>0&&Array.isArray(r.notes)}).slice().sort(function(a,b){return verCmp(b.version,a.version)});
 if(!releases.length)return '';
 return '<details><summary>脚本更新内容 · 高于 '+esc(current)+(mixed?'（按当前范围最低版本）':'')+'</summary>'+releases.map(function(r){return '<h4>'+esc(r.version)+'</h4><pre class="link" style="white-space:pre-wrap">'+esc(r.notes.join('\\n'))+'</pre>'}).join('')+'</details>';
}
var UPGRADE_STATES={pending:'未发送',sending:'已发送，待核对',checking:'等待核对版本',done:'已确认达到目标',failed:'服务器报告失败',rollback:'服务器报告已回滚',unknown:'响应中断，结果待核对'};
function upgradeRowText(row){
 return ['script','core'].filter(function(k){return row[k]}).map(function(k){
  var p=row[k],seen=p.checked?'（'+fmtTime(p.checked)+' 读到 '+p.installed+'）':'';
  return (k==='script'?'脚本与 agent':'内核')+' · '+(UPGRADE_STATES[p.state]||'状态未知')+seen+(p.hint?' · '+p.hint:'');
 }).join('；');
}
async function processUpgradeRow(batch,row,mode,dialog,changed){
 var endpoint='/api/upgrades/'+batch.id+'/'+encodeURIComponent(row.id);
 async function send(step,operation){
  row=(await api(endpoint,{body:{step:step,mode:operation}})).data;
  if(dialog.isConnected)changed(row);
 }
 for(var step of ['script','core']){
  if(!row[step]||row[step].state==='done')continue;
  if(!dialog.isConnected)return false;
  await send(step,mode);
  if(mode==='check')continue;
  var until=Date.now()+90000;
  while(row[step].state==='checking'&&Date.now()<until&&dialog.isConnected){
   await new Promise(function(resolve){setTimeout(resolve,3000)});
   if(!dialog.isConnected)return false;
   try{await send(step,'check')}catch(e){if(Date.now()>=until)throw e}
  }
  if(row[step].state!=='done')return false;
 }
 return ['script','core'].every(function(k){return !row[k]||row[k].state==='done'});
}
function upgradeHistoryDialog(){
 var dialog=modal('升级记录','<div class="bar"><label>批次 <select id="uh-select"></select></label><button id="uh-reload">刷新记录</button></div><div id="uh-body" aria-live="polite"></div>');
 var select=$('uh-select'),out=$('uh-body'),batch=null,seq=0,working=false;
 function table(){
  out.innerHTML='<div class="tablewrap"><table><thead><tr><th>服务器</th><th>执行状态</th><th>操作</th></tr></thead><tbody>'+
   batch.rows.map(function(r){
    var done=['core','script'].every(function(k){return !r[k]||r[k].state==='done'});
    return '<tr><td>'+esc(r.name)+'</td><td>'+esc(upgradeRowText(r))+'</td><td>'+(done?'':'<button data-uh="check" data-id="'+esc(r.id)+'">核对版本</button> <button data-uh="retry" data-id="'+esc(r.id)+'">核对并继续</button>')+'</td></tr>';
   }).join('')+'</tbody></table></div>';
 }
 async function load(){
  var ticket=++seq,id=select.value;if(!id)return;
  busy(out);try{var j=await api('/api/upgrades/'+id);if(ticket!==seq||!dialog.isConnected)return;batch=j.data;table()}catch(e){if(ticket===seq)fail(out,e)}
 }
 async function list(){
  var prev=select.value;busy(out);
  try{
   var records=(await api('/api/upgrades')).data;if(!dialog.isConnected)return;
   select.innerHTML=records.map(function(b){return '<option value="'+esc(b.id)+'">'+esc(fmtTime(b.created)+' · '+[b.script,b.core].filter(Boolean).join(' + ')+' · '+b.count+' 台')+'</option>'}).join('');
   if(!records.length){out.textContent='暂无升级记录';return}
   if(records.some(function(b){return b.id===prev}))select.value=prev;
   await load();
  }catch(e){fail(out,e)}
 }
 out.addEventListener('click',async function(e){
  var b=e.target.closest('[data-uh]');if(!b||working||!batch)return;
  var row=batch.rows.find(function(r){return r.id===b.dataset.id});if(!row)return;
  if(b.dataset.uh==='retry'&&!confirm('核对「'+row.name+'」当前版本，并执行仍未完成的升级步骤？'))return;
  working=true;select.disabled=true;$('uh-reload').disabled=true;b.disabled=true;
  try{
   await processUpgradeRow(batch,row,b.dataset.uh,dialog,function(update){Object.assign(row,update);table()});
  }catch(err){toast(upgradeErrorText(err.message))}
  finally{working=false;if(dialog.isConnected){select.disabled=false;$('uh-reload').disabled=false;await load()}}
 });
 select.addEventListener('change',load);$('uh-reload').addEventListener('click',list);list();
}
function upgradeDialog(preset){
 var dialog=modal('检查更新 / 升级','<div id="u-latest" class="small"></div>'+
 '<div class="bar" style="margin:8px 0"><span class="small">升级内容：</span><select id="u-what"><option value="script">sing-box-yg 脚本与 agent</option><option value="core">sing-box 内核：最新正式版</option><option value="corepre">sing-box 内核：最新测试版</option><option value="corever">sing-box 内核：指定版本</option><option value="both">脚本与 agent + 内核最新正式版</option></select>'+
 '<input id="u-ver" placeholder="如 1.12.10 或 1.13.0-rc.1" size="20" hidden></div>'+
 '<div class="tablewrap" style="margin:8px 0"><table><thead><tr><th><input type="checkbox" id="u-all"></th><th>服务器</th><th>当前脚本</th><th>当前agent</th><th>当前内核</th><th id="u-diff-title">内核差异</th><th>状态</th></tr></thead><tbody id="u-rows"></tbody></table></div>'+
 '<div class="bar"><button class="primary" id="u-go">升级所选</button><button id="u-outdated">一键升级全部需要升级的</button><button id="u-refresh">重新检查</button><button id="u-history">升级记录</button><span id="u-st" class="small muted"></span></div>'+
 '<p class="small muted">远程升级需在 VPS 的 sb → 19 → 6 单独授权。内核从 SagerNet 官方 Releases 下载，切换期间连接会中断。sbagent 1.4.12 起，同配置系列换核会校验并保留当前配置，跨越 1.10 兼容边界时会切换模板。手动勾选可切回正式版，一键升级不会降级。旧版本可能缺少安全修复，请先将旧版 agent 更新到 1.5.4。</p>');
 var st={},latestError='',running=false;
 function what(){return val('u-what')}
 function coreTarget(){var w=what(),L=S.latest||{};return w==='core'||w==='both'?L.core:w==='corepre'?L.corePre:w==='corever'?val('u-ver').trim().replace(/^v/,''):''}
 function needs(d){var w=what();if(!d)return false;if(w==='script')return needUpgrade(d);if(w==='both')return needUpgrade(d)||needCore(d,coreTarget());return needCore(d,coreTarget())}
 function unavailable(d){
  var L=S.latest||{},w=what();
  if(w!=='corever'&&(latestError||L.stale))return '下载源版本暂未确认';
  if((w==='script'||w==='both')&&(!L.script||!L.agent))return '未取得脚本或 agent 的目标版本';
  if((w==='script'||w==='both')&&(!d.script_version||!d.agent))return 'VPS 未返回已安装的脚本或 agent 版本';
  if(w!=='script'&&!CORE_RE.test(coreTarget()||''))return w==='corever'?'请输入有效的目标内核版本':'未取得目标内核版本';
  if(w!=='script'&&coreOrder(coreOf(d),coreTarget())===null)return 'VPS 未返回可比较的内核版本';
  return '';
 }
 function rowState(s){
  var x=S.status[s.id];
  if(!x||!x.data&&!x.error)return '<span class="muted">服务器版本未知</span>';
  if(x.error)return '<span class="err">'+esc(x.error)+'</span>';
  var reason=unavailable(x.data);
  if(reason)return '<span class="muted">'+esc(reason)+'</span>';
  if(['core','corepre'].includes(what())&&coreOrder(coreOf(x.data),coreTarget())===1)return '<span class="muted">手动勾选可切换到较低版本</span>';
  if(needs(x.data))return '<span class="err">需要升级</span>';
  if(what()!=='script'&&coreOrder(coreOf(x.data),coreTarget())===1)return '<span class="muted">当前内核较新</span>';
  return '<span class="okc">已是目标版本</span>';
 }
 function draw(){var L=S.latest||{};
  if(!dialog.isConnected)return;
  $('u-ver').hidden=what()!=='corever';
  $('u-outdated').hidden=what()==='corever';
  $('u-latest').innerHTML=(L.script?(L.stale||latestError?'上次确认：':'GitHub 最新：')+'脚本 <b>'+esc(L.script)+'</b> · agent <b>'+esc(L.agent)+'</b>　sing-box 正式版 <b>'+esc(L.core||'-')+'</b> · 测试版 <b>'+esc(L.corePre||'-')+'</b>'+releaseNotesHtml(preset):'<span class="muted">尚未取得最新版本</span>')+(latestError?'<p class="err">版本检查失败：'+esc(latestError)+'</p>':L.stale?'<p class="err">当前显示上次确认的版本。'+esc(L.refreshError||'请稍后重新检查。')+'</p>':'');
  var preview=what()==='script'?L.core:coreTarget();
  $('u-diff-title').textContent=what()==='script'?'正式版对比（仅预览）':'内核差异';
  // 复用同一版本的发布说明，逐台计算配置提醒。
  var comparisons=new Map();
  function previewFor(d){
   var current=coreOf(d);
   if(!comparisons.has(current))comparisons.set(current,coreDiffHtml(current,preview,L.coreNotes));
   return comparisons.get(current)+coreMigrationTip(d&&d.core_features,preview);
  }
  $('u-rows').innerHTML=S.servers.map(function(s){var x=S.status[s.id],d=x&&x.data;var inScope=!preset||preset.includes(s.id);
   var chk=inScope&&d&&!unavailable(d)&&needs(d);
   if(what()==='script'&&preset&&inScope)chk=true;
   return '<tr><td><input type="checkbox" data-u="'+esc(s.id)+'"'+(chk?' checked':'')+'></td><td>'+esc(s.name)+(s.group?' <span class="small muted">'+esc(s.group)+'</span>':'')+'</td><td>'+esc(d?d.script_version||'-':'-')+'</td><td>'+esc(d?d.agent:'-')+'</td><td>'+esc(coreOf(d)||'-')+'</td><td>'+previewFor(d)+'</td><td id="u-s-'+esc(s.id)+'">'+(st[s.id]||rowState(s))+'</td></tr>'}).join('');
 }
 function setBusy(disabled){
  if(dialog.isConnected)['u-refresh','u-go','u-outdated'].forEach(function(id){$(id).disabled=disabled});
 }
 function refresh(force){
  setBusy(true);$('u-st').textContent='检查中…';st={};latestError='';
  return Promise.all([
   loadLatest(force).catch(function(e){latestError=e.message}),
   parallelReads(S.servers,6,function(s){if(dialog.isConnected)return refreshOne(s.id,!!S.cycles[s.id])})
  ]).then(function(){if(dialog.isConnected){$('u-st').textContent='';draw()}})
    .finally(function(){setBusy(false)});
 }
 function run(ids,manual){
  if(running||$('u-refresh').disabled)return;
  var list=ids.map(srvById).filter(Boolean),w=what(),ver=coreTarget();
  if(w!=='corever'&&(latestError||!S.latest||S.latest.stale))return toast('请先重新检查并确认下载源版本');
  if(w!=='script'&&!CORE_RE.test(ver||''))return toast('内核版本格式错误');
  if(['core','corepre','both'].includes(w))list=list.filter(function(s){var d=S.status[s.id]?.data;return d&&!unavailable(d)&&(needs(d)||(manual&&w!=='both'&&coreOrder(coreOf(d),ver)===1))});
  if(!list.length)return toast('没有符合条件的服务器');
  var coreChanges=w==='both'?list.filter(function(s){return needCore(S.status[s.id]?.data,ver)}):w==='script'?[]:list;
  var crossing=coreChanges.some(function(s){return crossesCoreTemplate(coreOf(S.status[s.id]?.data),ver)});
  var downgrade=coreChanges.some(function(s){return coreOrder(coreOf(S.status[s.id]?.data),ver)===1});
  var label=w==='script'?'sing-box-yg 脚本':w==='both'?'脚本与 sing-box 内核 '+ver:'sing-box 内核 '+ver;
  var notes=[];
  if(w==='both')notes.push('脚本和内核分别检查，只更新需要升级的组件。');
  if(coreChanges.length)notes.push('内核切换期间连接会中断。');
  if(crossing)notes.push('跨越 1.10 兼容边界的服务器将切换配置模板。');
  if(downgrade)notes.push('将降级所选服务器，旧版本可能缺少安全修复或不兼容当前配置。');
  if(!confirm('对 '+list.length+' 台服务器执行 '+label+' 更新？'+(notes.length?'\\n'+notes.join('\\n'):'')))return;
  running=true;setBusy(true);
  $('u-st').textContent='升级中…';
  api('/api/upgrades',{body:{kind:downgrade?'corever':w,ids:list.map(function(s){return s.id}),script:S.latest?.script,agent:S.latest?.agent,core:ver}}).then(async function(j){
   var batch=j.data;
   var results=await parallelReads(batch.rows,3,async function(row){
    if(!dialog.isConnected)return false;
    var cell=function(text){st[row.id]=esc(text);var el=dialog.isConnected&&$('u-s-'+row.id);if(el)el.textContent=text};
    cell('核对当前版本…');
    try{
     var done=await processUpgradeRow(batch,row,'run',dialog,function(updated){cell(upgradeRowText(updated))});
     if(done&&dialog.isConnected)await refreshOne(row.id,true);
     return done;
    }catch(e){cell(upgradeErrorText(e.message));return false}
   });
   if(dialog.isConnected)$('u-st').textContent='已确认完成 '+results.filter(Boolean).length+' / '+results.length+' 台，可在升级记录中核对';
   scheduleRender();
  }).catch(function(e){if(dialog.isConnected)$('u-st').textContent=e.message})
   .finally(function(){running=false;setBusy(false)});
 }
 $('u-what').addEventListener('change',function(){st={};draw()});
 $('u-ver').addEventListener('input',function(){st={};draw()});
 $('u-all').addEventListener('change',function(){document.querySelectorAll('[data-u]').forEach(function(c){c.checked=checked('u-all')})});
 $('u-go').addEventListener('click',function(){run(Array.prototype.map.call(document.querySelectorAll('[data-u]:checked'),function(c){return c.getAttribute('data-u')}),true)});
 $('u-outdated').addEventListener('click',function(){run(S.servers.filter(function(s){var x=S.status[s.id];return x&&x.data&&!unavailable(x.data)&&needs(x.data)}).map(function(s){return s.id}))});
 $('u-refresh').addEventListener('click',function(){refresh(true)});
 $('u-history').addEventListener('click',upgradeHistoryDialog);
 draw();refresh(false);
}
function groupsDialog(){
 var groups=groupNames();
 modal('分组管理','<p class="small muted">服务器的分组在「编辑」中设置，或在「批量操作」中给勾选的服务器统一设置。这里可以重命名分组（改为空即取消分组）。</p>'+
 (groups.length?'<table><thead><tr><th>分组</th><th>服务器</th><th>重命名为</th><th></th></tr></thead><tbody>'+groups.map(function(x,i){return '<tr><td>'+esc(x[0]||'未分组')+'</td><td>'+x[1]+' 台</td><td><input id="gr-'+i+'" value="'+esc(x[0])+'"></td><td><button data-gi="'+i+'">保存</button></td></tr>'}).join('')+'</tbody></table>':'<p class="muted">暂无服务器</p>'),true);
 bind(null,'[data-gi]',function(b){var i=Number(b.getAttribute('data-gi'));api('/api/groups/rename',{body:{from:groups[i][0],to:val('gr-'+i)}}).then(function(j){S.servers=j.data;toast('已保存');closeModal();renderGrid()}).catch(function(e){toast(e.message)})});
}

// ---------- 访问日志
function logsDialog(s,preset){
 preset=preset||{};
 var m=modal('访问日志 · '+esc(s.name),
 '<div class="bar" style="margin-bottom:8px"><input id="l-ip" placeholder="源IP" size="16" value="'+esc(preset.ip||'')+'"><input id="l-q" placeholder="访问目标/关键字" size="18" value="'+esc(preset.q||'')+'">'+
 '<select id="l-proto"><option value="">全部协议</option>'+PROTOS.filter(function(p){return p[0]!=='vmess-argo'}).map(function(p){return '<option value="'+p[0]+'">'+p[1]+'</option>'}).join('')+'</select>'+
 '<select id="l-hours"><option value="1">1小时</option><option value="6">6小时</option><option value="24" selected>24小时</option><option value="72">3天</option><option value="">全部</option></select>'+
 '<select id="l-limit"><option>100</option><option selected>300</option><option>1000</option><option>3000</option></select>'+
 '<label><input type="checkbox" id="l-err">只看失败/探测</label><label><input type="checkbox" id="l-local">隐藏Argo/本地</label>'+
 '<button class="primary" id="l-go">查询</button><button id="l-raw">原始日志</button></div><div id="l-info" class="small muted"></div><div class="tablewrap" id="l-out"></div>');
 function q(){
  var out=$('l-out');busy(out);
  call(s.id,'logs',{ip:val('l-ip'),q:val('l-q'),proto:val('l-proto'),hours:val('l-hours')?Number(val('l-hours')):null,limit:Number(val('l-limit')),err:checked('l-err'),hidelocal:checked('l-local')})
  .then(function(d){
   $('l-info').textContent=(d.enabled?'':'⚠ 连接日志未开启（在「日志/流量/定时」中开启）。 ')+'日志 '+fmtBytes(d.size)+'，记录范围（服务器时间） '+(d.first||'-')+' ~ '+(d.last||'-')+'，显示 '+d.matched+' 条 / 共 '+d.total+' 条';
   if(!d.records.length){out.innerHTML='<p class="muted" style="padding:8px">没有匹配的记录</p>';return}
   out.innerHTML='<table><thead><tr><th>时间</th><th>协议</th><th>源IP</th><th>端口</th><th>访问目标</th><th>网络</th><th>出站</th><th>备注</th></tr></thead><tbody>'+
   d.records.map(function(r){var tgt=r.domain||r.dst||'';var note=(r.domain&&r.dst&&r.domain!==r.dst?'原始目标 '+r.dst+' ':'')+(r.odst?'出站目标 '+r.odst+' ':'')+(r.user?'用户 '+r.user+' ':'');
    return '<tr><td>'+esc(r.time)+'</td><td>'+esc(r.proto||'')+'</td><td><a data-ip="'+esc(r.src)+'">'+esc(r.src)+'</a>'+(isLocal(r.src)?' <span class="chip">Argo/CDN</span>':geoSpan(r.src))+'</td><td>'+esc(r.sport)+'</td>'+
    '<td class="wrap">'+(tgt?'<a data-q="'+esc(tgt.replace(/:\\d+$/,''))+'">'+esc(tgt)+'</a>':'')+'</td><td>'+esc(r.net)+'</td><td>'+esc(r.out||'')+'</td><td class="wrap'+(r.err?' err':'')+'">'+esc(r.err||note)+'</td></tr>'}).join('')+'</tbody></table>';
   geoFill(out);
   bind(out,'a[data-ip]',function(a){$('l-ip').value=a.getAttribute('data-ip');q()});
   bind(out,'a[data-q]',function(a){$('l-q').value=a.getAttribute('data-q');q()});
  }).catch(function(e){fail(out,e)});
 }
 $('l-go').addEventListener('click',q);
 m.querySelectorAll('input').forEach(function(i){i.addEventListener('keydown',function(e){if(e.key==='Enter')q()})});
 $('l-raw').addEventListener('click',function(){var out=$('l-out');busy(out);call(s.id,'rawlog',{lines:500}).then(function(d){out.innerHTML='<pre class="link" style="margin:0;white-space:pre-wrap">'+esc(d.lines.join('\\n'))+'</pre>'}).catch(function(e){fail(out,e)})});
 q();
}
function isLocal(ip){return ip==='::1'||/^127\\./.test(ip||'')}

// ---------- 连接统计
function statsDialog(s){
 modal('源IP与访问目标统计 · '+esc(s.name),
 '<div class="bar" style="margin-bottom:8px"><select id="s-hours"><option value="1">1小时</option><option value="6">6小时</option><option value="24" selected>24小时</option><option value="72">3天</option><option value="168">7天</option></select>'+
 '<span class="tabs bar"><button class="on" data-st="ip">按源IP</button><button data-st="dest">按访问目标</button></span></div><div id="s-sum" style="margin-bottom:8px"></div><div class="tablewrap" id="s-out"></div>');
 var data=null,tab='ip';
 function draw(){
  var out=$('s-out');if(!data)return;
  if(tab==='ip'){out.innerHTML='<table><thead><tr><th>源IP</th><th>连接数</th><th>失败</th><th>首次</th><th>最近</th><th>协议</th><th>常访问目标</th><th></th></tr></thead><tbody>'+
   data.ips.map(function(x){return '<tr><td>'+esc(x.ip)+(x.local?' <span class="chip">Argo/CDN</span>':geoSpan(x.ip))+'</td><td>'+x.count+'</td><td'+(x.err?' class="err"':'')+'>'+x.err+'</td><td>'+esc(x.first)+'</td><td>'+esc(x.last)+'</td><td>'+esc(x.protos.join(','))+'</td>'+
   '<td class="wrap">'+x.top.map(function(t){return esc(t[0])+' ('+t[1]+')'}).join('，')+'</td><td><a data-ip="'+esc(x.ip)+'">明细</a></td></tr>'}).join('')+'</tbody></table>';
   bind(out,'a[data-ip]',function(a){logsDialog(s,{ip:a.getAttribute('data-ip')})});
   geoFill(out);
  }else{out.innerHTML='<table><thead><tr><th>访问目标</th><th>次数</th><th>来源IP数</th><th>最近访问</th><th></th></tr></thead><tbody>'+
   data.dests.map(function(x){return '<tr><td class="wrap">'+esc(x.host)+'</td><td>'+x.count+'</td><td>'+x.ips+'</td><td>'+esc(x.last)+'</td><td><a data-q="'+esc(x.host)+'">明细</a></td></tr>'}).join('')+'</tbody></table>';
   bind(out,'a[data-q]',function(a){logsDialog(s,{q:a.getAttribute('data-q')})});
  }
 }
 function load(){
  busy($('s-out'));
  call(s.id,'stats',{hours:Number(val('s-hours')),top:300}).then(function(d){data=d;
   $('s-sum').innerHTML='<span class="stat"><b>'+esc(d.conns)+'</b> 连接</span><span class="stat"><b>'+esc(d.unique_ips)+'</b> 个源IP</span><span class="stat"><b>'+esc(d.unique_dests)+'</b> 个访问目标</span><span class="stat"><b class="'+(d.errors?'err':'')+'">'+esc(d.errors)+'</b> 失败/探测</span>';draw()})
  .catch(function(e){fail($('s-out'),e)});
 }
 $('s-hours').addEventListener('change',load);
 bind(null,'[data-st]',function(b){tab=b.getAttribute('data-st');document.querySelectorAll('[data-st]').forEach(function(x){x.classList.toggle('on',x===b)});draw()});
 load();
}

// ---------- 在线IP
function peersDialog(s){
 modal('当前在线客户端 · '+esc(s.name),'<p class="small muted">TCP连接取自 ss，Hysteria2/Tuic(UDP) 取自 conntrack（需系统已加载 nf_conntrack）</p><div class="tablewrap" id="p-out"></div>');
 busy($('p-out'));
 call(s.id,'peers').then(function(d){
  $('p-out').innerHTML=d.peers.length?'<table><thead><tr><th>源IP</th><th>协议</th><th>连接数</th><th></th></tr></thead><tbody>'+d.peers.map(function(p){return '<tr><td>'+esc(p.ip)+(p.local?' <span class="chip">Argo/CDN</span>':geoSpan(p.ip))+'</td><td>'+esc(p.proto)+'</td><td>'+p.conns+'</td><td><a data-ip="'+esc(p.ip)+'">访问记录</a></td></tr>'}).join('')+'</tbody></table>':'<p class="muted" style="padding:8px">当前没有在线客户端</p>';
  bind($('p-out'),'a[data-ip]',function(a){logsDialog(s,{ip:a.getAttribute('data-ip')})});
  geoFill($('p-out'));
 }).catch(function(e){fail($('p-out'),e)});
}

// ---------- 节点链接
function linksHtml(d){
 return (d.links||[]).concat(d.subs||[]).map(function(x){return '<div><b class="small">'+esc(x.name)+'</b> <a data-copy="'+esc(x.link)+'">复制</a><div class="link">'+esc(x.link)+'</div></div>'}).join('')||'<p class="muted">暂无节点链接</p>';
}
function linksDialog(s){
 modal('节点与订阅链接 · '+esc(s.name),'<p class="small err">链接即节点访问权限，请勿在不可信环境展示或分享（查看操作会记入审计日志）</p><div id="k-out"></div>');
 busy($('k-out'));
 call(s.id,'links').then(function(d){var o=$('k-out');o.innerHTML=linksHtml(d)+'<button id="k-all">复制全部节点链接</button>';
  $('k-all').addEventListener('click',function(){copy((d.links||[]).map(function(x){return x.link}).join('\\n'))})})
 .catch(function(e){fail($('k-out'),e)});
}

// ---------- 重置参数（单台/批量/全部）
function resetDialog(list,all){
 if(!list.length)return toast('没有服务器');
 modal((all?'一键全部重置参数':'防泄露参数重置')+' · '+esc(list.length===1?list[0].name:list.length+' 台服务器'),
 '<p class="small">重置后旧的节点链接与订阅链接<b class="err">立即失效</b>，客户端需重新导入。服务器会自动重新生成本地订阅、同步Gitlab订阅并推送TG（如已设置）；面板中的订阅会自动使用新参数。</p>'+
 (list.length>1?'<p class="small muted">对象：'+esc(list.map(function(s){return s.name}).join('、'))+'</p>':'')+
 '<div class="field"><label><input type="checkbox" id="r-uuid" checked>UUID(密码) + Vmess路径</label><label><input type="checkbox" id="r-reality" checked>Reality 密钥对与 short_id</label>'+
 '<label><input type="checkbox" id="r-subtoken" checked>服务器本地订阅链接路径</label><label><input type="checkbox" id="r-ports">Vless/Hy2/Tuic/Anytls 端口（需VPS防火墙放行全部端口；Vmess端口不变）</label>'+
 '<label><input type="checkbox" id="r-subs"'+(all?' checked':'')+'>同时重置面板中全部订阅链接（旧订阅地址失效）</label></div>'+
 '<div class="bar"><button class="primary" id="r-go">确认重置</button><span class="small muted" id="r-st"></span></div><div id="r-out" style="margin-top:10px"></div>');
 $('r-go').addEventListener('click',function(){
  var items=[];['uuid','reality','subtoken','ports'].forEach(function(k){if(checked('r-'+k))items.push(k==='uuid'?'uuid,path':k)});
  if(!items.length&&!checked('r-subs'))return toast('请至少选择一项');
  if(!confirm('确认重置 '+list.length+' 台服务器的参数？'))return;
  var btn=$('r-go');btn.disabled=true;$('r-st').textContent='重置中，每台约需10~60秒…';
  var out=$('r-out');out.innerHTML='';
  var jobs=items.length?list.map(function(s){
   var box=document.createElement('div');box.className='card';box.style.marginBottom='8px';box.innerHTML='<b>'+esc(s.name)+'</b> <span class="muted small">进行中…</span>';out.appendChild(box);
   return call(s.id,'reset',{items:items.join(',')}).then(function(d){
    var ch=d.changed||{};
    box.innerHTML='<b>'+esc(s.name)+'</b> <span class="small okc">✔ 已重置 '+esc(Object.keys(ch).join(','))+(d.active?'':'，<b class="err">但Sing-box未运行</b>')+'</span>'+
    (ch.ports?'<div class="small">新端口：'+esc(JSON.stringify(ch.ports))+'</div>':'')+(list.length===1?linksHtml(d):'');refreshOne(s.id);return true;
   },function(e){box.innerHTML='<b>'+esc(s.name)+'</b> <span class="err small">✘ '+esc(e.message)+'</span>';return false});
  }):[];
  Promise.all(jobs).then(function(rs){
   if(!checked('r-subs'))return rs;
   return api('/api/subs/rotate-all',{body:{}}).then(function(j){var box=document.createElement('div');box.className='card';
    box.innerHTML='<b>订阅链接已全部重置</b>'+j.data.map(function(x){return '<div class="small">'+esc(x.name)+' <a data-copy="'+esc(x.url)+'">复制</a><div class="link">'+esc(x.url)+'</div></div>'}).join('');out.appendChild(box);return rs});
  }).then(function(rs){var okn=rs.filter(Boolean).length;$('r-st').textContent=items.length?'完成：成功 '+okn+' 台，失败 '+(rs.length-okn)+' 台':'完成';btn.disabled=false})
  .catch(function(e){$('r-st').textContent=e.message;btn.disabled=false});
 });
}

// ---------- 日志/流量/定时 设置
function settingsDialog(s){
 modal('日志 / 流量 / 定时 · '+esc(s.name),'<div id="g-out"></div>',true);
 busy($('g-out'));
 call(s.id,'status').then(function(d){
  var lk=d.leak||{},pol=(d.log&&d.log.policy)||{},tr=d.traffic||{};
  var now=Date.now();
  $('g-out').innerHTML=
  '<div class="section"><h3>连接访问日志</h3><p class="small">状态：'+(d.log.enabled?'已开启，共 '+fmtBytes(d.log.size)+'（当前 '+fmtBytes(d.log.current)+'，归档 '+d.log.archives+' 份 '+fmtBytes(d.log.archive_size)+'）':'<span class="err">未开启</span>')+'</p>'+
  '<div class="bar"><button data-do="logon">开启</button><button data-do="logoff">关闭</button><button data-do="clearlog" class="danger">清空全部日志</button></div>'+
  '<div class="row" style="margin-top:8px"><div class="field"><span class="small muted">单文件上限(MB)</span><input id="g-mb" type="number" value="'+esc(pol.max_mb)+'"></div><div class="field"><span class="small muted">保留归档份数</span><input id="g-keep" type="number" value="'+esc(pol.keep)+'"></div>'+
  '<div class="field"><span class="small muted">归档保留天数(0不限)</span><input id="g-rd" type="number" value="'+esc(pol.retain_days)+'"></div><div class="field"><span class="small muted">&nbsp;</span><label><input type="checkbox" id="g-gz"'+(pol.compress?' checked':'')+'>gzip压缩归档</label></div></div>'+
  '<button id="g-pol" class="primary">保存日志策略</button>'+
  '<div class="bar small" style="margin-top:8px">按时间段删除日志：<input type="datetime-local" id="g-ls" value="'+localInput(now-30*86400000)+'"> 至 <input type="datetime-local" id="g-le" value="'+localInput(now-7*86400000)+'"><button id="g-lprune" class="danger">删除</button></div></div>'+
  '<div class="section"><h3>流量统计</h3><p class="small">状态：'+(tr.enabled?'统计中，数据库 '+fmtBytes(tr.db_size)+'，保留 '+esc(tr.retain_days)+' 天'+(tr.collector&&tr.collector!=='ok'?' <span class="err">采集异常：'+esc(tr.collector)+'</span>':''):'<span class="muted">未开启</span>')+(tr.available===false?' <span class="err">（缺少sqlite3）</span>':'')+'</p>'+
  '<div class="bar"><button data-do="trafficon">开启</button><button data-do="trafficoff">关闭</button>保留天数 <input id="g-tr" type="number" style="width:80px" value="'+esc(tr.retain_days||90)+'"><button id="g-trs">保存</button></div>'+
  '<div class="bar small" style="margin-top:8px">按时间段删除流量记录：<input type="datetime-local" id="g-ts" value="'+localInput(now-90*86400000)+'"> 至 <input type="datetime-local" id="g-te" value="'+localInput(now-30*86400000)+'"><button id="g-tprune" class="danger">删除</button></div></div>'+
  '<div class="section"><h3>定时自动重置（服务器时区）</h3><p class="small muted">'+esc(d.schedule||'未设置')+'</p><div class="bar"><button data-sch="daily">每天04:00</button><button data-sch="weekly">每周一04:00</button><button data-sch="off">关闭</button></div></div>'+
  '<div class="section"><h3>泄露检测（每小时一次）</h3>'+
  '<div class="bar small"><label><input type="checkbox" id="g-len"'+(lk.enabled?' checked':'')+'>开启</label> 最近 <input id="g-lh" type="number" style="width:70px" value="'+esc(lk.hours||24)+'"> 小时内，不同源IP超过 <input id="g-lt" type="number" style="width:70px" value="'+esc(lk.threshold||10)+'"> 个时'+
  '<select id="g-la"><option value="notify"'+(lk.action!=='reset'?' selected':'')+'>仅TG通知</option><option value="reset"'+(lk.action==='reset'?' selected':'')+'>自动重置并TG推送</option></select><button id="g-lsave" class="primary">保存</button><button id="g-lcheck">立即检测</button></div><div id="g-lres" class="small" style="margin-top:6px"></div></div>'+
 '<p class="small muted">API权限：'+permissionText(d.api&&d.api.perms)+(d.api&&d.api.allow&&d.api.allow.length?'；IP白名单：'+esc(d.api.allow.join(', ')):'')+'。权限与白名单只能在VPS上通过 sb → 19 修改。</p>';
  function act(a,p,msg,reload){return call(s.id,a,p).then(function(r){toast(msg);refreshOne(s.id);if(reload)settingsDialog(s);return r}).catch(function(e){toast(e.message)})}
  bind($('g-out'),'[data-do]',function(b){var a=b.getAttribute('data-do');if(a==='clearlog'&&!confirm('清空全部日志（含归档）？'))return;act(a,{},'已完成',true)});
  bind($('g-out'),'[data-sch]',function(b){act('schedule',{mode:b.getAttribute('data-sch'),items:'all'},'已保存',true)});
  $('g-pol').addEventListener('click',function(){act('logpolicy',{max_mb:Number(val('g-mb')),keep:Number(val('g-keep')),retain_days:Number(val('g-rd')),compress:checked('g-gz')},'日志策略已保存',true)});
  $('g-lprune').addEventListener('click',function(){
   var start=inputTime('g-ls'),end=inputTime('g-le');
   if(start===null||end===null||start>=end)return toast('请选择有效的时间范围');
   if(confirm('删除该时间段的日志？'))act('logprune',{start:start,end:end},'已删除',true).then(function(r){if(r)toast('删除 '+r.removed_lines+' 行')});
  });
  $('g-trs').addEventListener('click',function(){act('trafficconf',{retain_days:Number(val('g-tr'))},'已保存',true)});
  $('g-tprune').addEventListener('click',function(){
   var start=inputTime('g-ts'),end=inputTime('g-te');
   if(start===null||end===null||start>=end)return toast('请选择有效的时间范围');
   if(confirm('删除该时间段的流量记录？'))act('trafficpurge',{start:start,end:end},'已删除',true);
  });
  $('g-lsave').addEventListener('click',function(){act('leakconf',{enabled:checked('g-len'),hours:Number(val('g-lh')),threshold:Number(val('g-lt')),action:val('g-la'),items:'all'},'已保存')});
  $('g-lcheck').addEventListener('click',function(){call(s.id,'leakcheck').then(function(r){$('g-lres').innerHTML='最近 '+esc(r.hours)+' 小时：'+esc(r.unique_ips)+' 个源IP（阈值 '+esc(r.threshold)+'）'+(r.exceeded?' <b class="err">已超过阈值</b>':' 正常')+'<br>'+r.ips.slice(0,20).map(function(x){return esc(x[0])+'('+esc(x[1])+')'}).join('，')}).catch(function(e){toast(e.message)})});
 }).catch(function(e){fail($('g-out'),e)});
}

// ---------- API 审计日志（服务器端）
function apilogDialog(s){
 modal('API访问审计日志 · '+esc(s.name),'<p class="small muted">时间使用服务器时区。记录修改操作、权限拒绝和认证失败封禁等事件。</p><div class="tablewrap" id="al-out"></div>');
 busy($('al-out'));
 call(s.id,'apilog',{lines:500}).then(function(d){
  $('al-out').innerHTML=d.entries.length?'<table><thead><tr><th>时间</th><th>来源IP</th><th>操作</th><th>结果</th><th>参数/错误</th></tr></thead><tbody>'+d.entries.map(function(e){return '<tr><td>'+esc(e.time)+'</td><td>'+esc(e.ip)+geoSpan(e.ip)+'</td><td>'+esc(e.action)+'</td><td class="'+(e.ok?'okc':'err')+'">'+(e.ok?'成功':'失败')+'</td><td class="wrap">'+esc(e.error||JSON.stringify(e.params||{}))+'</td></tr>'}).join('')+'</tbody></table>':'<p class="muted" style="padding:8px">暂无记录</p>';
  geoFill($('al-out'));
 }).catch(function(e){fail($('al-out'),e)});
}

// ---------- 批量操作
function batchDialog(){
 var ids=Object.keys(S.selected).filter(function(k){return S.selected[k]&&srvById(k)});
 var list=ids.length?ids.map(srvById):visibleServers();
 modal('批量操作','<p class="small">对象：'+(ids.length?'已勾选的 ':S.groupFilter!=null?'分组「'+esc(S.groupFilter||'未分组')+'」的 ':'全部 ')+list.length+' 台 —— '+esc(list.map(function(s){return s.name}).join('、'))+'</p>'+
 '<div class="bar"><button id="x-reset" class="danger">批量重置参数</button><button id="x-restart">批量重启</button><button id="x-logon">批量开启日志</button><button id="x-tron">批量开启流量统计</button><button id="x-stats">汇总24小时源IP</button>'+
 '<input id="x-group" list="x-groups" placeholder="分组名（留空=取消分组）" size="16"><datalist id="x-groups">'+groupNames().filter(function(g){return g[0]}).map(function(g){return '<option value="'+esc(g[0])+'">'}).join('')+'</datalist><button id="x-setg">设置分组</button></div><div id="x-out" style="margin-top:10px"></div>',true);
 $('x-setg').addEventListener('click',function(){api('/api/servers/group',{body:{ids:list.map(function(s){return s.id}),group:val('x-group')}}).then(function(j){S.servers=j.data;S.selected={};closeModal();toast('已设置分组');renderGrid()}).catch(function(e){toast(e.message)})});
 $('x-reset').addEventListener('click',function(){resetDialog(list)});
 function each(action,params,label){
  var out=$('x-out');out.innerHTML='';
  list.forEach(function(s){var d=document.createElement('div');d.className='small';d.textContent=s.name+'：'+label+'中…';out.appendChild(d);
   call(s.id,action,params).then(function(){d.textContent=s.name+'：✔ 完成';refreshOne(s.id)},function(e){d.textContent=s.name+'：✘ '+e.message;d.className='small err'})});
 }
 $('x-restart').addEventListener('click',function(){if(confirm('重启 '+list.length+' 台服务器的 Sing-box？'))each('restart',{},'重启')});
 $('x-logon').addEventListener('click',function(){each('logon',{},'开启日志')});
 $('x-tron').addEventListener('click',function(){each('trafficon',{},'开启流量统计')});
 $('x-stats').addEventListener('click',function(){
  var out=$('x-out');busy(out,'汇总中…');
  Promise.all(list.map(function(s){return call(s.id,'stats',{hours:24,top:1000}).then(function(d){return{s:s,d:d}},function(e){return{s:s,e:e}})})).then(function(rs){
   var ipm={};rs.forEach(function(r){if(!r.d)return;r.d.ips.forEach(function(x){var o=ipm[x.ip]||(ipm[x.ip]={ip:x.ip,count:0,servers:[]});o.count+=x.count;o.servers.push(r.s.name)})});
   var arr=Object.keys(ipm).map(function(k){return ipm[k]}).sort(function(a,b){return b.count-a.count});
   out.innerHTML=rs.filter(function(r){return r.e}).map(function(r){return '<div class="err small">'+esc(r.s.name)+'：'+esc(r.e.message)+'</div>'}).join('')+
   '<div class="tablewrap"><table><thead><tr><th>源IP</th><th>连接数</th><th>访问的服务器</th></tr></thead><tbody>'+arr.map(function(x){return '<tr><td>'+esc(x.ip)+geoSpan(x.ip)+'</td><td>'+x.count+'</td><td class="wrap">'+esc(x.servers.join('、'))+'</td></tr>'}).join('')+'</tbody></table></div>';
   geoFill(out);
  });
 });
}

// ---------- 导入导出
function ioDialog(){
 modal('导入 / 导出','<div class="section"><h3>导出备份（服务器含Token、订阅）</h3><div class="bar"><input type="password" id="i-pw" placeholder="请输入管理密码确认"><button id="i-exp">导出为JSON</button></div></div>'+
 '<div class="section"><h3>导入</h3><div class="field"><span class="small muted">粘贴备份或服务器对接 JSON，先检查差异，再选择需要导入的项目。</span><textarea id="i-json" rows="8"></textarea></div><button id="i-go">预览差异</button> <span id="i-res" class="small"></span><div id="i-preview" hidden></div></div>',true);
 $('i-exp').addEventListener('click',function(){
  fetch('/api/export',{method:'POST',headers:{'x-sbyg':'1','content-type':'application/json'},body:JSON.stringify({password:$('i-pw').value}),credentials:'same-origin'}).then(function(r){
   if(!r.ok)return r.json().then(function(j){throw new Error(j.error||'导出失败')});
   return r.blob().then(function(b){var a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='sbyg-backup.json';a.click();setTimeout(function(){URL.revokeObjectURL(a.href)},5000)});
  }).catch(function(e){toast(e.message)});
 });
 var importSource=null,importPreview=null,importSequence=0;
 function clearImportPreview(){importSequence++;importPreview=null;var el=$('i-preview');if(el){el.hidden=true;el.innerHTML=''}if($('i-go'))$('i-go').disabled=false}
 $('i-json').addEventListener('input',function(){clearImportPreview();$('i-res').textContent='输入已变化，请重新预览。'});
 function showImportPreview(selected){
  var seq=++importSequence;
  importPreview=null;$('i-go').disabled=true;$('i-res').textContent='正在检查差异…';
  $('i-preview').querySelectorAll('input,button').forEach(function(el){el.disabled=true});
  var body={data:importSource};if(selected)body.selected=selected;
  api('/api/import/preview',{body:body}).then(function(j){
   if(seq!==importSequence||!$('i-preview'))return;
   importPreview=j.data;var p=j.data,out=$('i-preview');out.hidden=false;
   out.innerHTML='<p>新增服务器 '+p.added+' 台，覆盖 '+p.updated+' 台，新增订阅 '+p.subs+' 个，跳过 '+p.skipped+' 项。</p>'+
    p.items.map(function(item){return '<div class="section"><label><input type="checkbox" data-import="'+esc(item.key)+'"'+(item.selected?' checked':'')+(item.canSelect?'':' disabled')+'> '+esc(item.kind==='server'?'服务器':'订阅')+' · '+esc(item.name)+'</label> <span class="chip">'+({add:'新增',update:'覆盖',skip:'跳过'}[item.action]||'跳过')+'</span>'+
     (item.reason?'<p class="small muted">'+esc(item.reason)+'</p>':'')+
     (item.changes.length?'<div class="tablewrap"><table><thead><tr><th>字段</th><th>当前</th><th>导入后</th></tr></thead><tbody>'+item.changes.map(function(c){return '<tr><td>'+esc(c.field)+'</td><td>'+esc(c.before)+'</td><td>'+esc(c.after)+'</td></tr>'}).join('')+'</tbody></table></div>':'')+'</div>'}).join('')+
    '<div class="bar"><button class="primary" id="i-confirm"'+(p.added+p.updated+p.subs?'':' disabled')+'>确认导入</button><button id="i-cancel">取消</button></div>';
   $('i-res').textContent='取消勾选可保留当前配置。';
   out.querySelectorAll('[data-import]').forEach(function(box){box.addEventListener('change',function(){var next=importPreview.selected.filter(function(k){return k!==box.getAttribute('data-import')});if(box.checked)next.push(box.getAttribute('data-import'));showImportPreview(next)})});
   $('i-cancel').addEventListener('click',function(){clearImportPreview();$('i-res').textContent='已取消，配置未写入。'});
   $('i-confirm').addEventListener('click',function(){
    if(!importPreview)return;var current=importPreview;importPreview=null;out.querySelectorAll('input,button').forEach(function(el){el.disabled=true});$('i-json').disabled=true;$('i-res').textContent='正在导入…';
    api('/api/import/confirm',{body:{data:importSource,selected:current.selected,previewHash:current.previewHash}}).then(function(result){if(!$('i-res'))return;clearImportPreview();$('i-res').textContent='新增服务器 '+result.data.added+' 台，覆盖 '+result.data.updated+' 台，新增订阅 '+result.data.subs+' 个';loadServers()}).catch(function(e){if($('i-res'))$('i-res').textContent=e.message+'。请重新预览差异。'}).finally(function(){if($('i-json'))$('i-json').disabled=false});
   });
  }).catch(function(e){if(seq===importSequence&&$('i-res')){clearImportPreview();$('i-res').textContent=e.message}}).finally(function(){if(seq===importSequence&&$('i-go'))$('i-go').disabled=false});
 }
 $('i-go').addEventListener('click',function(){try{importSource=JSON.parse(val('i-json'))}catch(e){return toast('JSON格式错误')}showImportPreview()});
}

// ================= 流量统计
var DIMS=[['ip','源IP'],['host','访问地址'],['domain','主域名'],['country','IP归属地'],['isp','运营商/ASN'],['server','服务器'],['day','日期'],['hour','小时'],['month','月份'],['inbound','入站协议'],['outbound','出站'],['ip_host','源IP+访问地址'],['ip_inbound','源IP+协议']];
var RANGES=[['today','今天'],['yesterday','昨天'],['1h','最近1小时'],['6h','最近6小时'],['24h','最近24小时'],['7d','最近7天'],['30d','最近30天'],['week','本周'],['lastweek','上周'],['month','本月'],['lastmonth','上月'],['cycle','本流量周期'],['pcycle','上流量周期'],['custom','自定义']];
var TRAFFIC_PRESETS=[['今日逐时','today','hour','proxy'],['近7天按日','7d','day','proxy'],['服务器网卡','7d','server','nic'],['近24小时设备','24h','ip','proxy'],['近24小时访问域名','24h','domain','proxy']];
function timeGroup(group){return ['hour','day','month'].includes(group)}
function geoGroup(group){return ['ip','ip_host','ip_inbound','country','isp'].includes(group)}
var MB=1048576;
function scopeServers(scope){if(!scope)return S.servers.slice();if(scope.indexOf('g:')===0){var g=scope.slice(2);return S.servers.filter(function(s){return (s.group||'')===g})}var s=srvById(scope.slice(2));return s?[s]:[]}
function viewTraffic(){
 if(!S.servers.length){api('/api/servers').then(function(j){S.servers=j.data;if(j.data.length)viewTraffic();else $('view').innerHTML='<div class="card muted">请先添加服务器</div>'});return}
 var now=Date.now(),groups=groupNames();
 $('view').innerHTML='<div class="page-heading"><h2>流量统计</h2></div><div class="card section"><div class="query-fields">'+
 '<label>流量来源<select id="t-source"><option value="proxy">代理流量</option><option value="nic">服务器网卡</option></select></label>'+
 '<label>服务器范围<select id="t-scope"><option value="">全部服务器</option>'+(groups.length>1?groups.map(function(g){return '<option value="g:'+esc(g[0])+'">分组：'+esc(g[0]||'未分组')+'</option>'}).join(''):'')+
 S.servers.map(function(s){return '<option value="s:'+esc(s.id)+'">'+esc(s.name)+'</option>'}).join('')+'</select></label>'+
 '<label>时间范围<select id="t-range">'+RANGES.map(function(r){return '<option value="'+r[0]+'">'+r[1]+'</option>'}).join('')+'</select></label>'+
 '<label>分组维度<select id="t-group">'+DIMS.map(function(g){return '<option value="'+g[0]+'">按'+g[1]+'</option>'}).join('')+'</select></label></div>'+
 '<div id="t-custom" class="section-divider" hidden><div class="bar"><label>开始 <input type="datetime-local" id="t-start" value="'+localInput(now-86400000)+'"></label><label>结束 <input type="datetime-local" id="t-end" value="'+localInput(now)+'"></label></div></div>'+
 '<details class="panel-options section-divider" id="t-advanced"><summary>高级筛选与排序</summary><div class="bar">'+
 '<select id="t-sort"><option value="bytes">按合计排序</option><option value="up">按上行排序</option><option value="down">按下行排序</option><option value="conns">按连接数排序</option></select>'+
 '<select id="t-limit"><option>50</option><option selected>200</option><option>1000</option></select></div>'+
 '<div class="bar" id="t-proxy-filters" style="margin-top:6px"><input id="t-ip" placeholder="源IP" size="16"><input id="t-host" placeholder="访问地址/域名" size="18"><label class="small"><input type="checkbox" id="t-exact">精确匹配</label>'+
 '<select id="t-in"><option value="">全部协议</option>'+PROTOS.filter(function(p){return p[0]!=='vmess-argo'}).map(function(p){return '<option value="'+p[0]+'">'+p[1]+'</option>'}).join('')+'</select>'+
 '<select id="t-outb"><option value="">全部出站</option><option value="direct">直连 direct</option><option value="warp">WARP</option><option value="socks">Socks5</option></select>'+
 '<input id="t-loc" placeholder="归属地/运营商筛选" size="14" title="作用于源IP类结果，如 日本、移动、Google"></div>'+
 '<div class="bar" style="margin-top:6px"><input id="t-min" type="number" min="0" placeholder="最少MB" style="width:80px">'+
 '<label class="small"><input type="checkbox" id="t-split" checked>按服务器分别显示</label></div></details>'+
 '<div class="bar section-divider"><button class="primary" id="t-go">查询</button><button id="t-reset">重置条件</button><span class="small muted">时区 '+esc(zoneLabel(panelZone()))+'</span></div>'+
 '<div class="bar" id="t-presets" style="margin-top:8px">'+TRAFFIC_PRESETS.map(function(p,i){return '<button type="button" data-preset="'+i+'">'+p[0]+'</button>'}).join('')+'</div></div>'+
 '<div class="bar" id="t-crumb" style="margin-bottom:8px"></div><div id="t-sum" style="margin-bottom:10px"></div><div id="t-srvsum"></div><div id="t-chart"></div>'+
 '<div class="page-heading"><h3 class="result-heading">查询明细</h3><button id="t-csv">导出 CSV</button></div><div class="tablewrap" id="t-out"></div>'+
 '<div class="result-pages" id="t-pages" aria-label="查询明细分页" hidden><button id="t-prev">上一页</button><span id="t-page" class="small muted" role="status"></span><button id="t-next">下一页</button></div>';
 $('t-range').addEventListener('change',function(){$('t-custom').hidden=val('t-range')!=='custom'});
 $('t-source').addEventListener('change',function(){trafficControls();$('t-go').click()});
 $('t-group').addEventListener('change',trafficControls);
 bind($('t-presets'),'[data-preset]',function(b){
  var p=TRAFFIC_PRESETS[Number(b.getAttribute('data-preset'))];
  TS.preservePreference=false;TS.stack=[{label:p[0],q:{scope:val('t-scope'),range:p[1],group:p[2],source:p[3],sort:'bytes',limit:200,split:p[2]!=='hour'}}];runTraffic();
 });
 $('t-go').addEventListener('click',function(){TS.preservePreference=false;TS.stack=[{label:'查询',q:readControls()}];runTraffic()});
 $('t-reset').addEventListener('click',function(){S.lastTrafficQ=null;TS.preservePreference=false;viewTraffic()});
 $('t-csv').addEventListener('click',exportCsv);
 $('t-prev').addEventListener('click',function(){if(TS.movePage)TS.movePage(-1)});
 $('t-next').addEventListener('click',function(){if(TS.movePage)TS.movePage(1)});
 ['t-ip','t-host','t-loc','t-min'].forEach(function(id){$(id).addEventListener('keydown',function(e){if(e.key==='Enter')$('t-go').click()})});
 var q=S.lastTrafficQ?JSON.parse(JSON.stringify(S.lastTrafficQ)):{scope:'',range:'24h',group:'ip',sort:'bytes',limit:200,split:true};
 TS.preservePreference=!!S.trafficPreset;
 if(S.trafficPreset){q=S.trafficPreset;S.trafficPreset=null}
 if(S.trafficScope){q.scope=S.trafficScope;S.trafficScope=null}
 TS.stack=[{label:'查询',q:q}];
 runTraffic();
}
var TS={stack:[],rows:null};
var TRAFFIC_PAGE_SIZE=100;
function trafficControls(){
 var nic=val('t-source')==='nic',groups=$('t-group');
 Array.from(groups.options).forEach(function(o){o.disabled=nic&&o.value!=='server'&&!timeGroup(o.value)});
 if(nic&&groups.selectedOptions[0]?.disabled)groups.value='server';
 $('t-proxy-filters').hidden=nic;
 $('t-proxy-filters').style.display=nic?'none':'';
 $('t-sort').options[3].disabled=nic;
 if(nic&&val('t-sort')==='conns')$('t-sort').value='bytes';
 $('t-sort').disabled=timeGroup(groups.value);
 $('t-loc').disabled=!geoGroup(groups.value);
}
function readControls(){
 var previous=TS.stack[TS.stack.length-1]?.q;
 function boundary(id,key){
  var t=previous?.range==='custom'?previous[key]:null;
  return Number.isFinite(t)&&val(id)===localInput(t*1000)?t:inputTime(id);
 }
 var q={source:val('t-source'),scope:val('t-scope'),range:val('t-range'),cstart:boundary('t-start','cstart'),cend:boundary('t-end','cend'),group:val('t-group'),sort:val('t-sort'),limit:Number(val('t-limit')),minmb:Number(val('t-min'))||0,split:checked('t-split')};
 if(q.source!=='nic')Object.assign(q,{ip:val('t-ip'),host:val('t-host'),exact:checked('t-exact'),inbound:val('t-in'),outbound:val('t-outb'),loc:geoGroup(q.group)?val('t-loc'):''});
 return q;
}
function writeControls(q){$('t-scope').value=q.scope||'';$('t-range').value=q.range||'24h';$('t-custom').hidden=q.range!=='custom';if(q.range==='custom'&&q.cstart){$('t-start').value=localInput(q.cstart*1000);$('t-end').value=localInput(q.cend*1000)}
 $('t-group').value=q.group;$('t-sort').value=q.sort||'bytes';$('t-limit').value=String(q.limit||200);$('t-ip').value=q.ip||'';$('t-host').value=q.host||'';$('t-exact').checked=!!q.exact;
 $('t-in').value=q.inbound&&PROTOS.some(function(p){return p[0]===q.inbound})?q.inbound:'';$('t-outb').value=q.outbound&&['direct','warp','socks'].indexOf(q.outbound)>=0?q.outbound:'';$('t-loc').value=q.loc||'';$('t-min').value=q.minmb||'';$('t-split').checked=q.split!==false;
 $('t-source').value=q.source||'proxy';trafficControls();
 if(q.ip||q.host||q.inbound||q.outbound||q.loc||q.minmb||q.ip_exact||q.host_exact||q.domain_exact||q.country||q.isp)$('t-advanced').open=true}
function rangeOf(q){
 var now=Date.now(),t=Math.floor(now/1000),zone=panelZone(),local=new Date(panelClock.wall(now,zone));
 var y=local.getUTCFullYear(),m=local.getUTCMonth(),d=local.getUTCDate();
 function at(month,day){return Math.floor(panelClock.instant(Date.UTC(y,month,day),zone)/1000)}
 var monday=d-((local.getUTCDay()+6)%7);
 var r={today:[at(m,d),t],yesterday:[at(m,d-1),at(m,d)],'1h':[t-3600,t],'6h':[t-21600,t],'24h':[t-86400,t],'7d':[t-7*86400,t],'30d':[t-30*86400,t],week:[at(m,monday),t],lastweek:[at(m,monday-7),at(m,monday)],month:[at(m,1),t],lastmonth:[at(m-1,1),at(m,1)],custom:[q.cstart,q.cend]}[q.range||'24h'];
 if(r){if(!Number.isFinite(r[0])||!Number.isFinite(r[1])||r[0]>=r[1])return Promise.reject(new Error('请选择有效的时间范围'));return Promise.resolve(r)}
 var list=scopeServers(q.scope);
 if(list.length!==1||!list[0].cycle||list[0].cycle.mode==='off')return Promise.reject(new Error('「流量周期」需选择单台已设置周期的服务器（在服务器「编辑」中设置）'));
 return api('/api/servers/'+list[0].id+'/cycle',{body:{}}).then(function(j){var p=q.range==='cycle'?j.data.cur:j.data.prev;return [Math.floor(p.start/1000),Math.floor(Math.min(p.queryEnd==null?p.end:p.queryEnd,Date.now())/1000)]});
}
// agent 1.2.0 起支持精确筛选与新维度；旧版会忽略这些参数并返回全部数据，必须识别出来，避免把别人的流量算到所选IP上
var OLD_AGENT='该服务器 sbagent 版本过旧，不支持此查询，请在VPS上运行 sb 选择 7 更新脚本';
function oldAgent(d,needNew){return needNew&&d&&!('nic' in d)}
function ipOf(key,group){if(group==='ip')return key;if(group==='ip_host')return key.split(' -> ')[0];if(group==='ip_inbound')return key.split(' · ')[0];return null}
function agentParams(q,range,group,limit){
 var p={start:range[0],end:range[1],group:group,sort:q.sort,limit:limit,inbound:q.inbound,outbound:q.outbound,ip_exact:q.ip_exact,host_exact:q.host_exact,domain_exact:q.domain_exact};
 if(q.exact){if(q.ip&&!p.ip_exact)p.ip_exact=q.ip;if(q.host&&!p.host_exact)p.host_exact=q.host}else{p.ip=q.ip;p.host=q.host}
 return p;
}
// 用 UTC 小时的起点保留下钻边界。整天和整月按小时桶结束前的当地日期分组，
// 使跨越半小时时区午夜的桶归入新一天，与账期一致。
function trafficTimeRows(buckets,group,source,zone){
 var rows=new Map(),nic=source==='nic',hour=group==='hour';
 buckets.forEach(function(b){
  var up=nic?b.tx:b.up,down=nic?b.rx:b.down;
  if(nic?up==null||down==null:!(up||down||b.conns||b.proxySampled))return;
  var time=b.t*1000,local=panelClock.wall(time+(hour?0:3599999),zone),calendar=new Date(local);
  var key=calendar.toISOString().slice(0,hour?16:group==='month'?7:10).replace('T',' ');
  var id=hour?b.t:key,row=rows.get(id);
  if(!row){
   var start=b.t,end=b.t+3600;
   if(!hour){
    var y=calendar.getUTCFullYear(),m=calendar.getUTCMonth(),d=group==='month'?1:calendar.getUTCDate();
    function boundary(month,day){return Math.floor(panelClock.instant(Date.UTC(y,month,day),zone)/3600000)*3600}
    start=boundary(m,d);end=group==='month'?boundary(m+1,1):boundary(m,d+1);
   }
   row={key:key,start:start,end:end,up:0,down:0,conns:0,ips:hour?(b.ips??'—'):'—',hosts:hour?(b.hosts??'—'):'—',offset:hour?Math.round((local-time)/60000):0};
   rows.set(id,row);
  }
  row.up+=up;row.down+=down;row.conns+=nic?0:b.conns;
 });
 return Array.from(rows.values());
}
function nicAvailable(d){
 return !!(d.nic&&(Number.isFinite(d.nic.sampled)?d.nic.sampled>0:d.nic.rx||d.nic.tx));
}
function proxyAvailable(d){
 if(d.total&&Number.isFinite(d.total.sampled))return d.total.sampled>0;
 return d.total&&(d.total.up||d.total.down)||d.matched&&(d.matched.up||d.matched.down||d.matched.conns)?true:null;
}
function proxyAmount(d,filtered){
 var available=proxyAvailable(d),value=filtered?d.matched:d.total;
 return available===true||value.up||value.down?fmtBytes(value.up+value.down):available===false?'暂无样本':'覆盖未知';
}
function sortTrafficTimes(rows){
 var starts=new Map();
 rows.forEach(function(x){var prev=starts.get(x.key);starts.set(x.key,prev===undefined||prev===x.start?x.start:null)});
 rows.forEach(function(x){
  if(starts.get(x.key)!==null)return;
  var n=Math.abs(x.offset);
  x.key+=' UTC'+(x.offset<0?'-':'+')+String(Math.floor(n/60)).padStart(2,'0')+':'+String(n%60).padStart(2,'0');
 });
 return rows.sort(function(a,b){return b.start-a.start||String(a.srv?.name||'').localeCompare(String(b.srv?.name||''))});
}
function runTraffic(){
 var top=TS.stack[TS.stack.length-1],q=top.q,request=TS.request=(TS.request||0)+1;
 if(!TS.preservePreference)S.lastTrafficQ=TS.stack[0].q;
 writeControls(q);
 $('t-crumb').innerHTML=(TS.stack.length>1?'<button id="t-back">← 返回上一级</button>':'')+TS.stack.map(function(x,i){return i===TS.stack.length-1?'<b>'+esc(x.label)+'</b>':'<a data-ci="'+i+'">'+esc(x.label)+'</a> ›'}).join(' ');
 if($('t-back'))$('t-back').addEventListener('click',function(){TS.stack.pop();runTraffic()});
 bind($('t-crumb'),'[data-ci]',function(a){TS.stack=TS.stack.slice(0,Number(a.getAttribute('data-ci'))+1);runTraffic()});
 TS.rows=null;TS.movePage=null;$('t-pages').hidden=true;$('t-csv').disabled=true;
 busy($('t-out'),'查询中…');$('t-sum').innerHTML='';$('t-srvsum').innerHTML='';$('t-chart').innerHTML='';
 var list=scopeServers(q.scope),nicMode=q.source==='nic',timeline=timeGroup(q.group);
 var geoDim=!timeline&&(q.group==='country'||q.group==='isp'||!!q.country||!!q.isp);
 var split=q.split!==false&&list.length>1&&q.group!=='server';
 var agroup=timeline?'hour':q.group==='server'?'ip':geoDim?'ip':q.group,alimit=q.group==='server'?1:geoDim?5000:Math.max(q.limit,q.minmb||q.loc?1000:0);
 rangeOf(q).then(function(range){
  var params=agentParams(q,range,agroup,alimit);
  if(timeline)params.timeline=true;
  var needNew=params.ip_exact||params.host_exact||params.domain_exact||['domain','month','ip_inbound'].indexOf(agroup)>=0;
  return parallelReads(list,6,function(s){
   if(request!==TS.request||S.tab!=='traffic')return null;
   return call(s.id,'traffic',params).then(function(d){return oldAgent(d,needNew)?{s:s,e:new Error(OLD_AGENT)}:{s:s,d:d}},function(e){return{s:s,e:e}});
  }).then(function(rs){return{rs:rs,range:range}});
 }).then(function(res){
  if(request!==TS.request||S.tab!=='traffic')return;
  var tot={up:0,down:0},nic={rx:0,tx:0,servers:0},mt={up:0,down:0,conns:0},errs=[],off=[],per=[],partial=[];
  var rows=[],merged=Object.create(null);
  res.rs.forEach(function(r){
   if(r.e){errs.push(r.s.name+'：'+r.e.message);per.push({s:r.s,e:r.e});return}
   var d=r.d;per.push({s:r.s,d:d});
   if(!d.enabled)off.push(r.s.name);
   tot.up+=d.total.up;tot.down+=d.total.down;
   if(nicAvailable(d)){nic.rx+=d.nic.rx;nic.tx+=d.nic.tx;nic.servers++}
   mt.up+=d.matched.up;mt.down+=d.matched.down;mt.conns+=d.matched.conns;
   if(q.group==='server'){
    if(nicMode?nicAvailable(d):proxyAvailable(d)===true)rows.push({key:r.s.name,srv:r.s,up:nicMode?d.nic.tx:d.matched.up,down:nicMode?d.nic.rx:d.matched.down,conns:d.matched.conns,ips:'—',hosts:'—',servers:[r.s.name]});
    return;
   }
   if(timeline&&!Array.isArray(d.buckets)){errs.push(r.s.name+'：需要 sbagent 1.4.9 才能查询面板时区的时间分组');return}
   if(d.truncated)partial.push(r.s.name);
   var result=timeline?trafficTimeRows(d.buckets,q.group,q.source,panelZone()):d.rows;
   result.forEach(function(x){
    if(timeline)x.precision=trafficPrecision(d.collection,x.start,x.end,q.source);
    if(split){rows.push(Object.assign({},x,{srv:r.s,servers:[r.s.name]}));return}
    var key=timeline?x.start:x.key;
    var o=merged[key];
    if(!o){merged[key]=Object.assign({},x,{servers:[r.s.name]});return}
    o.up+=x.up;o.down+=x.down;o.conns+=x.conns;o.ips=timeline?'—':Math.max(o.ips,x.ips);o.hosts=timeline?'—':Math.max(o.hosts,x.hosts);o.servers.push(r.s.name);
    if(x.precision)o.precision=x.precision==='unknown'||o.precision==='unknown'?'unknown':'estimated';
   });
  });
  if(!split&&q.group!=='server')rows=Object.keys(merged).map(function(k){return merged[k]});
  var ipCol=geoDim||['ip','ip_host','ip_inbound'].indexOf(q.group)>=0;
  var geoRequired=geoDim||!!(q.loc&&ipCol);
  var geoIps=geoRequired?rows.map(function(x){return ipOf(x.key,geoDim?'ip':q.group)}).filter(Boolean):[];
  return (geoRequired?loadGeo(geoIps):Promise.resolve()).then(function(){
   if(request!==TS.request||S.tab!=='traffic')return;
   var gi=function(x){return GEO[ipOf(x.key,geoDim?'ip':q.group)]};
   if(q.country&&!timeline)rows=rows.filter(function(x){return geoText(gi(x))===q.country});
   if(q.isp&&!timeline)rows=rows.filter(function(x){return geoIsp(gi(x))===q.isp});
   if(q.loc&&ipCol){var lw=q.loc.toLowerCase();rows=rows.filter(function(x){var g=gi(x);return (geoText(g)+' '+geoIsp(g)+(g&&g.mobile?' 移动':'')+(g&&g.hosting?' 机房':'')+(g&&g.proxy?' 代理':'')).toLowerCase().indexOf(lw)>=0})}
   if(q.group==='country'||q.group==='isp'){
    var agg=Object.create(null);rows.forEach(function(x){var g=gi(x),k=q.group==='country'?(geoText(g)||'未知'):(geoIsp(g)||'未知');var id=(split?x.srv.id+'|':'')+k;
     var o=agg[id]||(agg[id]={key:k,srv:split?x.srv:null,up:0,down:0,conns:0,ips:0,hosts:0,servers:[]});o.up+=x.up;o.down+=x.down;o.conns+=x.conns;o.ips++;o.hosts=Math.max(o.hosts,x.hosts);x.servers.forEach(function(n){if(o.servers.indexOf(n)<0)o.servers.push(n)})});
    rows=Object.keys(agg).map(function(k){return agg[k]});
   }
   if(q.minmb)rows=rows.filter(function(x){return x.up+x.down>=q.minmb*MB});
   if(!timeline&&(q.country||q.isp||q.loc&&ipCol)||q.minmb){mt={up:0,down:0,conns:0};rows.forEach(function(x){mt.up+=x.up;mt.down+=x.down;mt.conns+=x.conns})}
   var sk={up:function(x){return x.up},down:function(x){return x.down},conns:function(x){return x.conns}}[q.sort]||function(x){return x.up+x.down};
   if(timeline)sortTrafficTimes(rows);else rows.sort(function(a,b){return sk(b)-sk(a)});
   var total=rows.length;
   if(rows.length>q.limit)rows=rows.slice(0,q.limit);
   TS.rows=rows;TS.group=q.group;TS.split=split;TS.source=q.source;
   var unknownGeo=new Set(geoIps.filter(function(ip){return !GEO[ip]})).size;
   drawTraffic(rows,q,list,{tot:tot,nic:nic,mt:mt,errs:errs,off:off,partial:partial,range:res.range,per:per,total:total,split:split,timeline:timeline,unknownGeo:unknownGeo});
  });
 }).catch(function(e){if(request===TS.request&&S.tab==='traffic')fail($('t-out'),e)});
}
function drawTraffic(arr,q,list,m){
 var nicMode=q.source==='nic',upLabel=nicMode?'发送':'上行',downLabel=nicMode?'接收':'下行';
 var proxySamples=(m.per||[]).filter(function(p){return p.d&&proxyAvailable(p.d)===true}).length;
 var proxyUnknown=(m.per||[]).filter(function(p){return p.d&&proxyAvailable(p.d)===null}).length;
 var proxyText=proxySamples||m.tot.up||m.tot.down?fmtBytes(m.tot.up+m.tot.down):proxyUnknown?'采样覆盖未知':'暂无采集数据';
 $('t-sum').innerHTML='<div class="card"><h3>流量汇总</h3><div class="small muted">'+esc(list.length===1?list[0].name:list.length+' 台服务器')+' · '+fmtTime(m.range[0]*1000).slice(0,16)+' ～ '+fmtTime(m.range[1]*1000).slice(0,16)+'</div><div class="query-results">'+
 '<div><span>代理总流量</span><b>'+proxyText+'</b><small>'+(proxySamples||m.tot.up||m.tot.down?'上行 '+fmtBytes(m.tot.up)+' · 下行 '+fmtBytes(m.tot.down)+' · '+proxySamples+'/'+list.length+' 台有样本':proxyUnknown?'旧版 agent 的零值覆盖无法确认':'所选时段尚无代理样本')+'</small></div>'+
 '<div><span>服务器网卡总量</span><b>'+(m.nic.servers?fmtBytes(m.nic.rx+m.nic.tx):'暂无采集数据')+'</b><small>'+(m.nic.servers?'发送 '+fmtBytes(m.nic.tx)+' · 接收 '+fmtBytes(m.nic.rx)+' · '+m.nic.servers+'/'+list.length+' 台有样本':'')+'</small></div>'+
 (nicMode?'':'<div><span>筛选代理流量</span><b>'+(proxySamples||m.mt.up||m.mt.down?fmtBytes(m.mt.up+m.mt.down):proxyUnknown?'覆盖未知':'暂无样本')+'</b><small>'+m.mt.conns+' 条连接</small></div>')+'</div><div class="small muted section-divider">网卡总量包含经过网卡的代理流量。查询按采集小时桶统计。共 '+m.total+' 项'+(m.total>arr.length?'，显示前 '+arr.length+' 项':'')+'</div>'+
 (m.partial.length?'<div class="small muted">'+esc(m.partial.join('、'))+'的时间表仅显示最新一段，缩短查询范围可查看较早数据。</div>':'')+
 (m.unknownGeo?'<div class="small muted">'+m.unknownGeo+' 个源 IP 未取得归属地，归属地筛选结果可能不完整。</div>':'')+
 (m.errs.length?'<div class="err small">'+esc(m.errs.join('；'))+'</div>':'')+(m.off.length?'<div class="small muted">未开启流量统计：'+esc(m.off.join('、'))+'</div>':'')+
 (m.per||[]).map(function(p){return p.d?'<div class="section-divider"><b class="small">'+esc(p.s.name)+' · 采集记录（'+esc(zoneLabel(panelZone()))+'）</b>'+collectionHtml(p.d,m.range,false)+'</div>':''}).join('')+'</div>';
 if(list.length>1&&q.group!=='server'){
  $('t-srvsum').innerHTML='<div class="tablewrap" style="margin-bottom:10px;max-height:220px"><table><thead><tr><th>服务器</th><th>分组</th><th class="num">代理总流量</th><th class="num">网卡流量</th><th class="num">筛选结果</th><th class="num">连接</th><th></th></tr></thead><tbody>'+
  m.per.map(function(p){if(p.e)return '<tr><td>'+esc(p.s.name)+'</td><td>'+esc(p.s.group)+'</td><td colspan="5" class="err small">'+esc(p.e.message)+'</td></tr>';var d=p.d;
   return '<tr><td><a data-scope="'+esc(p.s.id)+'">'+esc(p.s.name)+'</a></td><td>'+esc(p.s.group)+'</td><td class="num">'+proxyAmount(d,false)+'</td><td class="num">'+(nicAvailable(d)?fmtBytes(d.nic.rx+d.nic.tx):'—')+'</td><td class="num"><b>'+proxyAmount(d,true)+'</b></td><td class="num">'+d.matched.conns+'</td><td class="small muted">'+(d.enabled?'':'未开启统计')+'</td></tr>'}).join('')+'</tbody></table></div>';
  bind($('t-srvsum'),'a[data-scope]',function(a){var n=JSON.parse(JSON.stringify(q));n.scope='s:'+a.getAttribute('data-scope');TS.stack.push({label:srvById(a.getAttribute('data-scope')).name,q:n});runTraffic()});
 }
 if(m.timeline&&arr.length&&!m.split)$('t-chart').innerHTML=chart(arr.slice().reverse(),upLabel,downLabel);
 var max=arr.reduce(function(mx,x){return Math.max(mx,x.up+x.down)},0)||1,page=0,pages=Math.ceil(arr.length/TRAFFIC_PAGE_SIZE);
 var result=$('t-out'),pager=$('t-pages');
 $('t-csv').disabled=!arr.length;
 function showPage(){
  var start=page*TRAFFIC_PAGE_SIZE,end=Math.min(start+TRAFFIC_PAGE_SIZE,arr.length);
  $('t-page').textContent=(start+1)+'–'+end+' / '+arr.length;
  $('t-prev').disabled=page===0;$('t-next').disabled=page+1>=pages;pager.hidden=pages<=1;
  drawTrafficTable(result,arr.slice(start,end),q,list,m,max,nicMode,upLabel,downLabel);
 }
 TS.movePage=function(direction){var target=page+direction;if(target>=0&&target<pages){page=target;showPage();result.scrollTop=0}};
 showPage();
}
function drawTrafficTable(out,rows,q,list,m,max,nicMode,upLabel,downLabel){
 var label=DIMS.find(function(g){return g[0]===q.group})[1],ipCol=['ip','ip_host','ip_inbound'].includes(q.group);
 out.innerHTML=rows.length?'<table><thead><tr>'+(m.split?'<th>服务器</th>':'')+'<th>'+esc(label)+'</th>'+(ipCol?'<th>归属地</th><th>运营商</th>':'')+'<th class="num">'+upLabel+'</th><th class="num">'+downLabel+'</th><th class="num">合计</th><th>占比</th>'+(nicMode?'':'<th class="num">连接</th><th class="num">IP数</th><th class="num">地址数</th>')+(!m.split&&list.length>1&&q.group!=='server'?'<th>服务器</th>':'')+'<th></th></tr></thead><tbody>'+
 rows.map(function(x,i){var t=x.up+x.down,ip=ipCol?ipOf(x.key,q.group):null,g=ip?GEO[ip]:null;
  return '<tr>'+(m.split?'<td>'+esc(x.srv?x.srv.name:x.servers.join('、'))+(x.srv&&x.srv.group?' <span class="small muted">'+esc(x.srv.group)+'</span>':'')+'</td>':'')+
  '<td class="wrap">'+(nicMode&&q.group==='hour'?esc(x.key):'<a data-drill="'+i+'">'+esc(x.key)+'</a>')+(x.precision?'<div class="small muted">'+(x.precision==='estimated'?'含累计补差估算':'采集完整性未知')+'</div>':'')+(ip?' <span data-traffic-ip="'+esc(ip)+'" data-geo-field="tags">'+geoTags(g)+'</span>':'')+'</td>'+
  (ipCol?'<td data-traffic-ip="'+esc(ip||'')+'" data-geo-field="location">'+esc(geoText(g)||'—')+'</td><td class="wrap small" data-traffic-ip="'+esc(ip||'')+'" data-geo-field="isp">'+esc(geoIsp(g)||'—')+'</td>':'')+
  '<td class="num">'+fmtBytes(x.up)+'</td><td class="num">'+fmtBytes(x.down)+'</td><td class="num"><b>'+fmtBytes(t)+'</b></td><td><div class="meter"><i style="width:'+Math.max(1,Math.round(t/max*100))+'%"></i></div></td>'+(nicMode?'':'<td class="num">'+x.conns+'</td><td class="num">'+x.ips+'</td><td class="num">'+x.hosts+'</td>')+
  (!m.split&&list.length>1&&q.group!=='server'?'<td class="small">'+esc(x.servers.join('、'))+'</td>':'')+'<td>'+(ip?'<a data-dev="'+i+'">IP 连接详情</a>':'')+'</td></tr>'}).join('')+'</tbody></table>':'<p class="muted" style="padding:8px">没有数据</p>';
 bind(out,'a[data-drill]',function(a){drill(rows[Number(a.getAttribute('data-drill'))],q,m.range)});
 bind(out,'a[data-dev]',function(a){
  var row=rows[Number(a.getAttribute('data-dev'))];
  deviceDialog(ipOf(row.key,q.group),row.srv?[row.srv]:list,m.range);
 });
 if(ipCol){
  var cells=Array.from(out.querySelectorAll('[data-traffic-ip]'));
  loadGeo(cells.map(function(cell){return cell.getAttribute('data-traffic-ip')})).then(function(){
   cells.forEach(function(cell){
    if(!cell.isConnected)return;
    var g=GEO[cell.getAttribute('data-traffic-ip')],field=cell.getAttribute('data-geo-field');
    if(field==='tags')cell.innerHTML=geoTags(g);
    else cell.textContent=(field==='isp'?geoIsp(g):geoText(g))||'—';
   });
  });
 }
}
function drill(x,q,range){
 var n=JSON.parse(JSON.stringify(q)),k=x.key,label,g=q.group;
 if(x.srv){n.scope='s:'+x.srv.id}
 if(g==='server'){n.scope='s:'+x.srv.id;n.group=q.source==='nic'?'day':'ip';label=x.srv.name}
 else if(g==='ip'){n.ip_exact=k;n.group='host';label='IP '+k}
 else if(g==='host'){n.host_exact=k;n.group='ip';label=k}
 else if(g==='domain'){n.domain_exact=k;n.group='host';label=k}
 else if(g==='country'){n.country=k;n.group='ip';label=k}
 else if(g==='isp'){n.isp=k;n.group='ip';label=k}
 else if(g==='inbound'){n.inbound=k;n.group='ip';label=k}
 else if(g==='outbound'){n.outbound=k;n.group='ip';label='出站 '+k}
 else if(g==='ip_host'){var p=k.split(' -> ');n.ip_exact=p[0];n.host_exact=p[1];n.group='hour';label=k}
 else if(g==='ip_inbound'){var p2=k.split(' · ');n.ip_exact=p2[0];n.inbound=p2[1];n.group='host';label=k}
 else{n.range='custom';n.cstart=Math.max(x.start,range[0]);n.cend=Math.min(x.end,range[1]);n.group=g==='month'?'day':g==='day'?'hour':'ip_host';label=k}
 if(n.ip_exact&&!['country','isp'].includes(g)){delete n.country;delete n.isp;delete n.loc}
 if(x.srv&&g!=='server')label=x.srv.name+' · '+label;
 TS.stack.push({label:label,q:n});runTraffic();
}
function deviceDialog(ip,list,range){
 modal('IP 连接详情 · '+esc(ip),'<p class="small muted">源 IP 是 VPS 在连接入口看到的地址。同一 IP 可能由多台设备共享，也可能是 CDN 或代理转发地址。</p><div id="dv-geo" class="card" style="margin-bottom:10px"></div><div id="dv-sum"></div><div id="dv-out"></div>');
 var geo=$('dv-geo'),summary=$('dv-sum'),out=$('dv-out');
 busy(out);
 loadGeo([ip]).then(function(){var g=GEO[ip];
  geo.innerHTML=g&&!g.local?'<div class="kv"><span>源 IP</span><span><b>'+esc(ip)+'</b> '+geoTags(g)+'</span><span>归属地（IP 库）</span><span>'+esc(geoText(g))+'</span><span>运营商</span><span>'+esc(g.isp||'-')+'</span><span>组织</span><span>'+esc(g.org||'-')+'</span><span>ASN</span><span>'+esc(g.as||'-')+'</span>'+
  '<span>IP 库标记</span><span>'+(g.hosting?'机房或服务器':g.proxy?'代理或 VPN 出口':g.mobile?'移动网络':'—')+'</span></div>':
  '<span class="muted">'+(g&&g.local?'内网/本机地址（Vmess 经 Argo/CDN 转发时显示为 127.0.0.1 或 CDN 节点）':'未查询到归属地（可在设置中更换数据源）')+'</span>';
 });
  var base={start:range[0],end:range[1],ip_exact:ip},span=range[1]-range[0];
  summary.innerHTML='<div class="small muted"><p>查询服务器：'+esc(list.map(function(s){return s.name}).join('、'))+'</p><p>代理流量区间（'+esc(zoneLabel(panelZone()))+'）：'+fmtTime(range[0]*1000).slice(0,16)+' ~ '+fmtTime(range[1]*1000).slice(0,16)+'</p><p>按该源 IP 汇总整个区间。当前连接为查询时的快照，最近日志取服务器保留的记录。图表、访问地址时间和日志使用对应 VPS 的时区。</p></div>';
  Promise.all(list.map(function(s){
   return Promise.all([call(s.id,'traffic',Object.assign({group:'host',limit:50},base)),call(s.id,'traffic',Object.assign({group:'inbound',limit:20},base)),
    call(s.id,'traffic',Object.assign({group:span>3*86400?'day':'hour',limit:2000},base)),call(s.id,'peers').catch(function(){return{peers:[],unavailable:true}}),
    call(s.id,'logs',{ipx:ip,limit:30}).catch(function(){return{records:[],unavailable:true}})]).then(function(r){
     if(oldAgent(r[0],true))return{s:s,e:new Error(OLD_AGENT)};
     r[4].records=(r[4].records||[]).filter(function(l){return l.src===ip});return{s:s,r:r}},function(e){return{s:s,e:e}});
  })).then(function(rs){
  summary.innerHTML+=rs.map(function(x){return x.e?'':'<div class="section-divider"><b class="small">'+esc(x.s.name)+' · 采集记录（'+esc(zoneLabel(panelZone()))+'）</b>'+collectionHtml(x.r[0],range,false)+'</div>'}).join('');
  var seen=rs.filter(function(x){if(x.e)return true;var h=x.r[0].matched;return h.up||h.down||h.conns||x.r[4].records.length||x.r[3].peers.some(function(p){return p.ip===ip})||x.r[3].unavailable||x.r[4].unavailable});
  if(!seen.length){out.innerHTML='<p class="muted">该源 IP 在所选区间没有代理流量统计，当前连接和已保留日志中也没有匹配记录。</p>';return}
  summary.innerHTML+='<div class="tablewrap" style="margin-bottom:10px"><table><thead><tr><th>经由服务器</th><th>分组 / 地址</th><th class="num">区间代理流量</th><th class="num">区间连接数</th><th>入站协议</th><th>最近连接日志（VPS 时间）</th><th>当前连接</th></tr></thead><tbody>'+
  seen.map(function(x){if(x.e)return '<tr><td>'+esc(x.s.name)+'</td><td colspan="6" class="err small">'+esc(x.e.message)+'</td></tr>';
   var h=x.r[0].matched,peer=x.r[3].peers.filter(function(p){return p.ip===ip})[0],logs=x.r[4].records;
   return '<tr><td><b>'+esc(x.s.name)+'</b></td><td class="small">'+esc(x.s.group||'-')+' / '+esc(x.s.host)+'</td><td class="num">'+fmtBytes(h.up+h.down)+'</td><td class="num">'+h.conns+'</td><td class="small">'+esc(x.r[1].rows.map(function(p){return p.key}).join('、'))+'</td>'+
   '<td class="small">'+(logs.length?esc(logs[logs.length-1].time)+' ~ '+esc(logs[0].time):x.r[4].unavailable?'查询失败':'—')+'</td><td>'+(x.r[3].unavailable?'查询失败':peer?'<span class="okc">'+esc(peer.conns)+' 条</span>':'未观测到活动连接')+'</td></tr>'}).join('')+'</tbody></table></div>';
  out.innerHTML=seen.map(function(x){
   if(x.e)return '';
   var hosts=x.r[0],tl=x.r[2],logs=x.r[4].records||[];
   var hmax=hosts.rows.reduce(function(m,y){return Math.max(m,y.up+y.down)},0)||1;
   return '<div class="card section"><h3>通过「'+esc(x.s.name)+'」（'+esc(x.s.host)+'）访问的地址 <span class="small muted">'+hosts.rows.length+' 个，'+fmtBytes(hosts.matched.up+hosts.matched.down)+'</span></h3>'+
   (logs.length?'<p class="small muted">源端口：'+esc(logs.map(function(l){return l.sport}).filter(function(v,i,a){return v&&a.indexOf(v)===i}).slice(0,10).join(', '))+'</p>':'')+
   (tl.rows.length?chart(tl.rows):'')+
   '<div class="tablewrap" style="max-height:280px"><table><thead><tr><th>访问地址</th><th class="num">上行</th><th class="num">下行</th><th class="num">合计</th><th>占比</th><th class="num">连接</th><th>时间</th></tr></thead><tbody>'+hosts.rows.map(function(h){var t=h.up+h.down;
    return '<tr><td class="wrap">'+esc(h.key)+'</td><td class="num">'+fmtBytes(h.up)+'</td><td class="num">'+fmtBytes(h.down)+'</td><td class="num"><b>'+fmtBytes(t)+'</b></td><td><div class="meter"><i style="width:'+Math.max(1,Math.round(t/hmax*100))+'%"></i></div></td><td class="num">'+h.conns+'</td><td class="small">'+esc(h.first.slice(5,16))+' ~ '+esc(h.last.slice(5,16))+'</td></tr>'}).join('')+'</tbody></table></div>'+
   (logs.length?'<details style="margin-top:6px"><summary class="small">最近 '+logs.length+' 条连接日志</summary><div class="tablewrap" style="max-height:240px"><table><thead><tr><th>时间</th><th>协议</th><th>端口</th><th>目标</th><th>备注</th></tr></thead><tbody>'+logs.map(function(l){return '<tr><td>'+esc(l.time)+'</td><td>'+esc(l.proto||'')+'</td><td>'+esc(l.sport)+'</td><td class="wrap">'+esc(l.domain||l.dst)+'</td><td class="wrap'+(l.err?' err':'')+'">'+esc(l.err||l.out||'')+'</td></tr>'}).join('')+'</tbody></table></div></details>':'')+'</div>';
  }).join('');
 }).catch(function(e){fail(out,e)});
}
function chart(arr,upLabel,downLabel){
 if(!arr.length)return '';
 upLabel=upLabel||'上行';downLabel=downLabel||'下行';
 function bytes(v){v=Number(v);return Number.isFinite(v)&&v>0?v:0}
 var rows=arr.map(function(x){return {key:String(x.key==null?'':x.key),up:bytes(x.up),down:bytes(x.down),precision:x.precision}}),max=0,peak=0;
 rows.forEach(function(x,i){if(x.up+x.down>max){max=x.up+x.down;peak=i}});
 function detail(x){return x.key+' · ↑ '+fmtBytes(x.up)+' · ↓ '+fmtBytes(x.down)+' · 合计 '+fmtBytes(x.up+x.down)+(x.precision==='estimated'?' · 含累计补差，时点及归属为估算':x.precision==='unknown'?' · 采集完整性未知':'')}
 var bars=rows.map(function(x,i){var text=detail(x),scale=max||1,label=x.key.length>10?x.key.slice(11):x.key.length===10?x.key.slice(5):x.key;
  return '<button class="chart-column" type="button" tabindex="'+(i===peak?'0':'-1')+'" data-chart-detail="'+esc(text)+'" aria-label="'+esc(text)+'" title="'+esc(text)+'"><span class="chart-stack" aria-hidden="true"><i class="chart-down" style="height:'+(x.down/scale*100)+'%"></i><i class="chart-up" style="height:'+(x.up/scale*100)+'%"></i></span><span class="chart-label" aria-hidden="true">'+(i%Math.ceil(rows.length/8)===0?esc(label):'')+'</span></button>';
 });
 return '<div class="card traffic-chart" role="group" aria-label="流量图表"><div class="chart-legend"><span><i class="chart-up"></i>'+esc(upLabel)+'</span><span><i class="chart-down"></i>'+esc(downLabel)+'</span></div><div class="chart-readout" aria-live="polite">'+esc(detail(rows[peak]))+'</div><div class="chart-layout"><div class="chart-scale" aria-hidden="true"><span>'+fmtBytes(max)+'</span><span>'+fmtBytes(max/2)+'</span><span>0</span></div><div class="chart-scroll"><div class="chart-columns" style="min-width:'+Math.max(0,rows.length*24)+'px">'+bars.join('')+'</div></div></div></div>';
}
function chartInspect(e){
 var bar=e.target.closest('[data-chart-detail]');if(!bar)return;
 var root=bar.closest('.traffic-chart');root.querySelector('.chart-readout').textContent=bar.getAttribute('data-chart-detail');
 if(e.type==='click'||e.type==='focusin'){root.querySelectorAll('[data-chart-detail]').forEach(function(b){b.tabIndex=b===bar?0:-1})}
}
document.addEventListener('pointerover',chartInspect);document.addEventListener('focusin',chartInspect);document.addEventListener('click',chartInspect);
document.addEventListener('keydown',function(e){
 var bar=e.target.closest('[data-chart-detail]');if(!bar)return;
 var target;if(e.key==='ArrowRight')target=bar.nextElementSibling;else if(e.key==='ArrowLeft')target=bar.previousElementSibling;else if(e.key==='Home')target=bar.parentNode.firstElementChild;else if(e.key==='End')target=bar.parentNode.lastElementChild;else return;
 e.preventDefault();if(target){target.focus({preventScroll:true});target.scrollIntoView({block:'nearest',inline:'nearest'})}
});
function csvCell(v){
 if(typeof v==='number'&&Number.isFinite(v))return String(v);
 var s=String(v==null?'':v);
 if(/^[\\t\\r\\n]|^\\s*[=+@－＝＋＠-]/.test(s))s='’'+s;
 return '"'+s.replace(/"/g,'""')+'"';
}
function exportCsv(){
 if(!TS.rows||!TS.rows.length)return toast('请先查询');
 var nic=TS.source==='nic';
 var ipCol=['ip','ip_host','ip_inbound'].indexOf(TS.group)>=0;
 var lines=['server,key,'+(ipCol?'location,isp,':'')+(nic?'tx,rx,total':'upload,download,total,conns,ips,hosts')].concat(TS.rows.map(function(x){var ip=ipCol?ipOf(x.key,TS.group):null,g=ip?GEO[ip]:null;
  return [x.srv?x.srv.name:x.servers.join('/'),x.key].concat(ipCol?[geoText(g),geoIsp(g)]:[]).concat([x.up,x.down,x.up+x.down],nic?[]:[x.conns,x.ips,x.hosts]).map(csvCell).join(',')}));
 var a=document.createElement('a'),url=URL.createObjectURL(new Blob(['\\ufeff'+lines.join('\\n')],{type:'text/csv'}));a.href=url;a.download='traffic-'+(nic?'nic-':'')+TS.group+'.csv';a.click();setTimeout(function(){URL.revokeObjectURL(url)},5000);
}

// ================= 订阅管理
function viewSubs(){
 $('view').innerHTML='<div class="page-heading"><h2>订阅管理</h2><button class="primary" id="u-new">新建订阅</button></div>'+
 '<details class="card section panel-options"><summary>节点缓存与批量操作</summary><div class="bar"><button id="u-refresh">刷新全部节点缓存</button><button id="u-rot" class="danger">重置全部订阅链接</button></div><div id="u-cache" class="small muted section-divider"></div></details><div class="grid" id="u-list"></div>';
 $('u-new').addEventListener('click',function(){editSub()});
 $('u-refresh').addEventListener('click',function(){$('u-cache').textContent='刷新中…';api('/api/links/refresh',{body:{}}).then(function(j){var bad=j.data.filter(function(x){return !x.ok});toast('已刷新 '+(j.data.length-bad.length)+' 台'+(bad.length?'，失败 '+bad.length+' 台':''));loadSubs()}).catch(function(e){toast(e.message)})});
 $('u-rot').addEventListener('click',function(){if(confirm('重置全部订阅链接？旧订阅地址将立即失效。'))api('/api/subs/rotate-all',{body:{}}).then(function(j){toast('已重置');drawSubs(j.data)}).catch(function(e){toast(e.message)})});
 loadSubs();
}
function loadSubs(){
 var cache=$('u-cache'),list=$('u-list');
 Promise.all([api('/api/subs'),api('/api/links'),api('/api/servers')]).then(function(r){S.links=r[1].data;S.servers=r[2].data;
  if($('u-list')!==list)return;
  cache.innerHTML='节点缓存：'+(S.links.map(function(x){return esc(x.name)+' '+(x.t?x.count+' 个 / '+fmtTime(x.t):'<span class="err">无缓存</span>')}).join('；')||'无服务器');drawSubs(r[0].data)}).catch(function(e){if($('u-list')===list)fail(list,e)});
}
function drawSubs(list){
 var el=$('u-list');if(!el)return;S.subs=list;
 if(!list.length){el.innerHTML='<div class="card muted">还没有订阅。新建订阅后，可把多台服务器的节点和自定义节点合并为一个订阅链接（Base64格式，适用于 v2rayN/NekoBox/小火箭等）。</div>';return}
 el.innerHTML=list.map(function(s){var st=s.stat||{hits:0,ips:[]};
  var names=s.servers.map(function(id){var x=srvById(id);return x?x.name:'(已删除)'});
  var expired=s.expires&&s.expires<Date.now();
  return '<div class="card"><h3>'+esc(s.name)+' <span class="chip '+(expired?'err':s.enabled?'okc':'muted')+'">'+(expired?'已过期':s.enabled?'已启用':'已停用')+'</span></h3>'+
  '<div class="link">'+esc(s.url)+'</div><div class="bar small"><a data-copy="'+esc(s.url)+'">复制订阅链接</a><a data-copy="'+esc(s.url+'?format=plain')+'">复制明文格式链接</a></div>'+
  '<div class="kv"><span>服务器</span><span>'+(names.length?esc(names.join('、')):'无')+'</span><span>协议</span><span>'+(s.protos.length?esc(s.protos.join('、')):'全部')+'</span>'+
  '<span>自定义节点</span><span>'+s.custom.length+' 个</span><span>访问</span><span>'+st.hits+' 次，'+st.ips.length+' 个IP'+(st.last?'，最近 '+fmtTime(st.last.t)+' '+esc(st.last.ip):'')+'</span>'+
  '<span>链接重置</span><span>'+fmtTime(s.rotated)+'</span>'+(s.expires?'<span>到期</span><span>'+fmtTime(s.expires)+'</span>':'')+(s.note?'<span>备注</span><span>'+esc(s.note)+'</span>':'')+'</div>'+
  '<div class="actions"><button data-su="edit" data-id="'+esc(s.id)+'">编辑</button><button data-su="preview" data-id="'+esc(s.id)+'">预览节点</button><button data-su="ips" data-id="'+esc(s.id)+'">访问IP</button>'+
  '<button data-su="rotate" data-id="'+esc(s.id)+'" class="danger">重置链接</button><button data-su="del" data-id="'+esc(s.id)+'" class="danger">删除</button></div></div>'}).join('');
 bind(el,'[data-su]',function(b){var id=b.getAttribute('data-id'),a=b.getAttribute('data-su'),s=list.filter(function(x){return x.id===id})[0];
  if(a==='edit')return editSub(s);
  if(a==='rotate'){if(confirm('重置「'+s.name+'」的订阅链接？旧链接立即失效。'))api('/api/subs/'+id+'/rotate',{body:{}}).then(function(j){toast('已重置');drawSubs(j.data)}).catch(function(e){toast(e.message)});return}
  if(a==='del'){if(confirm('删除订阅「'+s.name+'」？'))api('/api/subs/'+id,{method:'DELETE'}).then(function(j){drawSubs(j.data)}).catch(function(e){toast(e.message)});return}
  if(a==='ips'){var st=s.stat||{ips:[]};modal('订阅访问IP · '+esc(s.name),'<p class="small muted">如出现陌生IP，说明订阅链接可能已泄露，请重置订阅链接，并对相关服务器重置参数。</p><div class="tablewrap"><table><thead><tr><th>IP</th><th>地区</th><th>次数</th><th>首次</th><th>最近</th></tr></thead><tbody>'+st.ips.map(function(x){return '<tr><td>'+esc(x.ip)+geoSpan(x.ip)+'</td><td>'+esc(x.cc)+'</td><td>'+(x.n||1)+'</td><td>'+fmtTime(x.first)+'</td><td>'+fmtTime(x.last)+'</td></tr>'}).join('')+'</tbody></table></div>'+(st.last?'<p class="small muted">最近客户端：'+esc(st.last.ua)+'</p>':''),true);geoFill($('modal'));return}
  if(a==='preview'){modal('节点预览 · '+esc(s.name),'<div id="pv"></div>',true);var preview=$('pv');busy(preview);api('/api/subs/'+s.id+'/preview',{body:{}}).then(function(j){if(!preview.isConnected)return;var d=j.data;preview.innerHTML='<p class="small">'+(d.enabled?'已启用':'已停用')+(d.expired?' · 已到期':d.expires?' · 到期时间 '+esc(fmtTime(d.expires)):' · 无到期时间')+' · 共 '+d.lines.length+' 个节点</p>'+d.lines.map(function(l){return '<div class="link">'+esc(l)+'</div>'}).join('')}).catch(function(e){if(preview.isConnected)fail(preview,e)})}
 });
}
var PROTO_LABEL={vless:'Vless',vmess:'Vmess','vmess-argo':'Vmess-Argo',hysteria2:'Hy2',tuic:'Tuic',anytls:'Anytls',other:'节点'};
function applyTpl(tpl,v){return String(tpl||'{server}-{proto}').replace(/\\{(\\w+)\\}/g,function(all,k){return v[k]!==undefined&&v[k]!==null?String(v[k]):all}).slice(0,64)}
function customName(link){if(link.indexOf('vmess://')===0){try{return JSON.parse(decodeURIComponent(escape(atob(link.slice(8).trim())))).ps||''}catch(e){return ''}}var i=link.indexOf('#');if(i<0)return '';try{return decodeURIComponent(link.slice(i+1))}catch(e){return link.slice(i+1)}}
function editSub(s){
 s=s||{servers:[],protos:[],custom:[],enabled:true,rename:true,tpl:'{server}-{proto}',names:{},exclude:[]};
 var names=Object.assign({},s.names||{}),exclude={};(s.exclude||[]).forEach(function(k){exclude[k]=1});
 var ex=s.expires?localInput(s.expires):'',groups=groupNames();
 modal(s.id?'编辑订阅':'新建订阅',
 '<div class="row"><div class="field"><span class="small muted">名称</span><input id="e-name" value="'+esc(s.name||'')+'"></div><div class="field"><span class="small muted">到期时间（可选）</span><input type="datetime-local" id="e-exp" value="'+ex+'"></div></div>'+
 '<div class="field"><span class="small muted">包含的服务器'+(groups.length>1?'　按分组全选：'+groups.map(function(g,i){return '<a data-eg="'+i+'">'+esc(g[0]||'未分组')+'</a>'}).join(' '):'')+'</span><div class="bar">'+S.servers.map(function(x){var c=(S.links||[]).filter(function(l){return l.id===x.id})[0];return '<label><input type="checkbox" data-es="'+esc(x.id)+'"'+(s.servers.indexOf(x.id)>=0?' checked':'')+'>'+esc(x.name)+(x.group?' <span class="small muted">'+esc(x.group)+'</span>':'')+(c&&c.t?'':' <span class="small err">(无缓存)</span>')+'</label>'}).join('')+'</div></div>'+
 '<div class="field"><span class="small muted">协议（不选表示全部）</span><div class="bar">'+PROTOS.map(function(p){return '<label><input type="checkbox" data-ep="'+p[0]+'"'+(s.protos.indexOf(p[0])>=0?' checked':'')+'>'+p[1]+'</label>'}).join('')+'</div></div>'+
 '<div class="field"><span class="small muted">自定义节点链接（每行一个，支持 vless/vmess/hysteria2/tuic/anytls/trojan/ss 等）</span><textarea id="e-custom" rows="4">'+esc(s.custom.join('\\n'))+'</textarea></div>'+
 '<div class="section card"><h3>节点命名</h3><div class="bar small"><label><input type="checkbox" id="e-ren"'+(s.rename?' checked':'')+'>未单独命名的节点使用模板</label>'+
 '模板 <input id="e-tpl" size="22" value="'+esc(s.tpl||'{server}-{proto}')+'"><button id="e-fill">按模板填充全部</button><button id="e-pre">加前缀</button><button id="e-suf">加后缀</button><button id="e-rep">查找替换</button><button id="e-clr">清空单独命名</button></div>'+
 '<p class="small muted">模板变量：{server} 服务器名、{group} 分组、{proto} 协议、{type} 链接类型、{host} 服务器地址、{n} 序号、{orig} 原名称。单独设置的名称优先；重名自动加序号；重置参数后名称保持不变。取消勾选可从订阅中排除该节点。</p>'+
 '<div class="tablewrap" style="max-height:340px"><table><thead><tr><th><input type="checkbox" id="e-all" checked title="全选"></th><th>服务器</th><th>协议</th><th>原名称</th><th>订阅中的名称</th></tr></thead><tbody id="e-nodes"><tr><td colspan="5" class="muted">加载中…</td></tr></tbody></table></div></div>'+
 '<div class="row"><div class="field"><label><input type="checkbox" id="e-en"'+(s.enabled?' checked':'')+'>启用</label></div><div class="field"><span class="small muted">备注</span><input id="e-note" value="'+esc(s.note||'')+'"></div></div>'+
 '<div class="bar"><button class="primary" id="e-save">保存</button><span class="err small" id="e-err"></span></div>');
 var nodes=[];
 function selServers(){return Array.prototype.map.call(document.querySelectorAll('[data-es]:checked'),function(c){return c.getAttribute('data-es')})}
 function selProtos(){return Array.prototype.map.call(document.querySelectorAll('[data-ep]:checked'),function(c){return c.getAttribute('data-ep')})}
 function collect(){document.querySelectorAll('[data-nk]').forEach(function(inp){var k=inp.getAttribute('data-nk');if(inp.value.trim())names[k]=inp.value.trim();else delete names[k]});
  document.querySelectorAll('[data-nx]').forEach(function(c){var k=c.getAttribute('data-nx');if(c.checked)delete exclude[k];else exclude[k]=1})}
 function draw(){
  var protos=selProtos(),order=selServers(),n=0,tpl=val('e-tpl'),ren=checked('e-ren');
  var rows=[];order.forEach(function(id){nodes.forEach(function(x){if(x.serverId===id&&(!protos.length||protos.indexOf(x.proto)>=0))rows.push(x)})});
  $('e-custom').value.split(/\\r?\\n/).map(function(l){return l.trim()}).filter(Boolean).forEach(function(l,i){rows.push({key:'c|'+i,server:'自定义',group:'',proto:'other',protoLabel:(l.split(':')[0]||'').toUpperCase(),label:'custom',orig:customName(l),host:''})});
  $('e-nodes').innerHTML=rows.length?rows.map(function(x){var inc=!exclude[x.key];if(inc)n++;
   var preview=ren&&x.label!=='custom'?applyTpl(tpl,{server:x.server,group:x.group,proto:x.protoLabel||PROTO_LABEL[x.proto]||x.proto,type:x.label,host:x.host,n:n,orig:x.orig}):x.orig;
   return '<tr><td><input type="checkbox" data-nx="'+esc(x.key)+'"'+(inc?' checked':'')+'></td><td>'+esc(x.server)+(x.group?' <span class="small muted">'+esc(x.group)+'</span>':'')+'</td><td>'+esc(x.protoLabel||PROTO_LABEL[x.proto]||x.proto)+'</td><td class="wrap small">'+esc(x.orig)+'</td>'+
   '<td><input data-nk="'+esc(x.key)+'" value="'+esc(names[x.key]||'')+'" placeholder="'+esc(preview)+'" size="26"'+(inc?'':' disabled')+'></td></tr>'}).join(''):'<tr><td colspan="5" class="muted">请选择服务器或添加自定义节点（服务器显示「无缓存」时，先在订阅页点击「刷新全部节点缓存」）</td></tr>';
  document.querySelectorAll('[data-nx]').forEach(function(c){c.addEventListener('change',function(){collect();draw()})});
  document.querySelectorAll('[data-nk]').forEach(function(i){i.addEventListener('change',collect)});
  TSUB=rows;
 }
 var TSUB=[];
 function load(){var ids=selServers();collect();
  (ids.length?api('/api/subs/nodes?ids='+encodeURIComponent(ids.join(','))):Promise.resolve({data:[]})).then(function(j){nodes=j.data.map(function(x){return Object.assign(x,{host:(srvById(x.serverId)||{}).host||''})});draw()}).catch(function(e){$('e-err').textContent=e.message});
 }
 document.querySelectorAll('[data-es]').forEach(function(c){c.addEventListener('change',load)});
 document.querySelectorAll('[data-ep]').forEach(function(c){c.addEventListener('change',function(){collect();draw()})});
 bind(null,'[data-eg]',function(a){var g=groups[Number(a.getAttribute('data-eg'))][0];document.querySelectorAll('[data-es]').forEach(function(c){var x=srvById(c.getAttribute('data-es'));if(x&&(x.group||'')===g)c.checked=true});load()});
 $('e-custom').addEventListener('change',function(){collect();draw()});
 $('e-tpl').addEventListener('input',function(){collect();draw()});
 $('e-ren').addEventListener('change',function(){collect();draw()});
 $('e-all').addEventListener('change',function(){var on=checked('e-all');TSUB.forEach(function(x){if(on)delete exclude[x.key];else exclude[x.key]=1});draw()});
 function eachInput(fn){collect();document.querySelectorAll('[data-nk]:not([disabled])').forEach(function(inp){var v=fn(inp.value||inp.placeholder,inp);if(v!=null)inp.value=v});collect();draw()}
 $('e-fill').addEventListener('click',function(){eachInput(function(v,inp){return inp.placeholder})});
 $('e-pre').addEventListener('click',function(){var p=prompt('前缀（如 🇯🇵 或 [家庭] ）');if(p)eachInput(function(v){return p+v})});
 $('e-suf').addEventListener('click',function(){var p=prompt('后缀');if(p)eachInput(function(v){return v+p})});
 $('e-rep').addEventListener('click',function(){var a=prompt('查找内容');if(!a)return;var b=prompt('替换为','');if(b==null)return;eachInput(function(v){return v.split(a).join(b)})});
 $('e-clr').addEventListener('click',function(){if(confirm('清空全部单独命名？（将按模板或原名称显示）')){names={};draw()}});
 $('e-save').addEventListener('click',function(){
  collect();
  var expires=val('e-exp')===ex?(s.expires||0):readDateTime('e-exp')??0;
  if(!Number.isFinite(expires))return toast('请选择有效的到期时间');
  var body={id:s.id,name:val('e-name'),expires:expires,rename:checked('e-ren'),tpl:val('e-tpl'),enabled:checked('e-en'),custom:$('e-custom').value,note:val('e-note'),
   servers:selServers(),protos:selProtos(),names:names,exclude:Object.keys(exclude)};
  api('/api/subs',{body:body}).then(function(j){closeModal();drawSubs(j.data);toast('已保存')}).catch(function(e){$('e-err').textContent=e.message});
 });
 load();
}

// ================= 审计日志
var KINDS={login:'登录',op:'服务器操作',panel:'面板变更'};
function viewAudit(){
 var now=Date.now();
 $('view').innerHTML='<div class="page-heading"><h2>审计日志</h2><span class="small muted">时区 '+esc(zoneLabel(panelZone()))+'</span></div><div class="card section"><div class="bar"><select id="a-kind" aria-label="日志类型"><option value="">全部类型</option><option value="login">登录</option><option value="op">服务器操作</option><option value="panel">面板变更</option></select>'+
 '<input id="a-ip" placeholder="IP" size="14"><input id="a-q" placeholder="关键字（操作/服务器/详情）" size="20"><input type="datetime-local" id="a-from"> 至 <input type="datetime-local" id="a-to">'+
 '<button class="primary" id="a-go">查询</button></div><div class="bar section-divider" id="a-presets"><button data-audit-days="1">最近 24 小时</button><button data-audit-days="7">最近 7 天</button><button data-audit-days="0">不限日期</button></div></div>'+
 '<div class="tablewrap" id="a-out"></div><div class="bar" style="margin-top:8px"><span id="a-count" class="small muted" role="status"></span><button id="a-more" hidden>加载更多</button></div>'+
 '<details class="panel-options card section" style="margin-top:12px"><summary>清理日志</summary><div class="bar small"><label>开始 <input type="datetime-local" id="a-pf" value="'+localInput(now-365*86400000)+'"></label><label>结束 <input type="datetime-local" id="a-pt" value="'+localInput(now-7*86400000)+'"></label><button id="a-purge" class="danger">删除该区间</button><span class="muted">需要二次验证</span></div></details>';
 var cursor=null,items=[],filters='',seq=0,out=$('a-out'),next=$('a-more'),count=$('a-count');
 function q(more,range){
  if(more&&(!cursor||next.disabled))return;
  if(!more){
   var from=range?range[0]:readDateTime('a-from'),to=range?range[1]:readDateTime('a-to');
   if(Number.isNaN(from)||Number.isNaN(to)||(from!==null&&to!==null&&from>to))return toast('请选择有效的时间范围');
   var search=new URLSearchParams({kind:val('a-kind'),ip:val('a-ip'),q:val('a-q'),limit:'200'});
   if(from!==null)search.set('from',from);if(to!==null)search.set('to',to);
   filters=search.toString();items=[];cursor=null;next.hidden=true;count.textContent='';busy(out);
  }
  var req=++seq;next.disabled=true;
  api('/api/audit?'+filters+(more?'&cursor='+encodeURIComponent(cursor):'')).then(function(j){
   if(req!==seq||!out.isConnected)return;
   items=items.concat(j.data.items);cursor=j.data.cursor;next.hidden=!cursor;
   count.textContent='已加载 '+items.length+' 条';
   out.innerHTML=items.length?'<table><thead><tr><th>时间</th><th>类型</th><th>操作</th><th>服务器</th><th>IP</th><th>结果</th><th>详情</th></tr></thead><tbody>'+items.map(function(e){
    return '<tr><td>'+fmtTime(e.t)+'</td><td>'+esc(KINDS[e.k]||e.k)+'</td><td>'+esc(e.a)+'</td><td>'+esc(e.s)+'</td><td>'+(e.ip&&e.ip!=='unknown'?esc(e.ip)+geoSpan(e.ip):'<span class="muted">未知</span>')+(e.cc?' <span class="chip">'+esc(e.cc)+'</span>':'')+'</td><td class="'+(e.ok?'okc':'err')+'">'+(e.ok?'成功':'失败')+'</td><td class="wrap">'+esc(e.m)+(e.u?' <span class="muted">'+esc(e.u)+'</span>':'')+'</td></tr>'}).join('')+'</tbody></table>':'<p class="muted" style="padding:8px">'+(cursor?'本批没有匹配记录，可以继续检查更早的时间。':'没有匹配记录。')+'</p>';
   geoFill(out);
  }).catch(function(e){if(req!==seq||!out.isConnected)return;if(more)toast(e.message);else fail(out,e)})
    .finally(function(){if(req===seq)next.disabled=false});
 }
 $('a-go').addEventListener('click',function(){q(false)});
 next.addEventListener('click',function(){q(true)});
 bind($('a-presets'),'[data-audit-days]',function(button){
  var days=Number(button.getAttribute('data-audit-days')),end=Date.now(),start=end-days*86400000;
  $('a-from').value=days?localInput(start):'';$('a-to').value=days?localInput(end):'';
  q(false,days?[start,end]:[null,null]);
 });
 $('a-purge').addEventListener('click',function(){
  if(!S.me.settings.totp)return toast('删除审计日志需要二次验证，请先在「设置 → 安全与审计」中开启二次验证');
  var from=readDateTime('a-pf'),to=readDateTime('a-pt');
  if(!Number.isFinite(from)||!Number.isFinite(to)||from>=to)return toast('请选择有效的时间范围');
  modal('删除审计日志','<p class="small">将删除 '+fmtTime(from)+' 至 '+fmtTime(to)+' 的审计日志，此操作不可恢复，并会记入新的审计日志。</p><div class="bar"><input id="ap-code" inputmode="numeric" autocomplete="one-time-code" placeholder="6位二次验证码"><button class="danger" id="ap-go">验证并删除</button></div><p class="err small" id="ap-err"></p>',true);
  $('ap-go').addEventListener('click',function(){api('/api/audit/purge',{body:{from:from,to:to,code:val('ap-code')}}).then(function(j){closeModal();toast('已删除 '+j.data.deleted+' 条');q(false)}).catch(function(e){$('ap-err').textContent=e.message})});
 });
 q(false);
}

// ================= 设置
function viewSettings(){
 api('/api/me').then(function(j){if(S.tab!=='settings')return;S.me=j;var st=j.settings,ev=j.events;
  var browserZone=Intl.DateTimeFormat().resolvedOptions().timeZone;
  var zones=Array.from(new Set(['UTC','Asia/Shanghai',browserZone].concat(typeof Intl.supportedValuesOf==='function'?Intl.supportedValuesOf('timeZone'):[])));
  $('view').innerHTML=
  '<div class="page-heading"><h2>设置</h2></div><div class="settings-grid"><div>'+
  '<div class="card section"><h3>基本</h3><div class="row"><div class="field"><label class="small muted" for="c-title">面板标题</label><input id="c-title" value="'+esc(st.title)+'"></div>'+
  '<div class="field"><label class="small muted" for="c-tz">面板时区</label><div class="bar"><input id="c-tz" list="c-zones" value="'+esc(st.tz)+'" placeholder="Asia/Shanghai 或 8"><button type="button" id="c-localtz">使用浏览器时区</button></div>'+
  '<datalist id="c-zones">'+zones.map(function(zone){return '<option value="'+esc(zone)+'"></option>'}).join('')+'</datalist><span class="small muted">用于时间显示、筛选、流量周期和日报。地区时区会随夏令时调整，也支持固定 UTC 偏移小时。</span></div>'+
  '</div></div><div class="card section"><h3>安全与审计</h3><div class="row"><div class="field"><span class="small muted">登录有效期（小时）</span><input id="c-sess" type="number" value="'+esc(st.sessionHours)+'"></div>'+
  '<div class="field"><span class="small muted">审计日志保留天数（缩短需二次验证码）</span><input id="c-ad" type="number" value="'+esc(st.auditDays)+'"></div>'+
  '<div class="field"><span class="small muted">二次验证码（缩短保留天数时填写）</span><input id="c-adcode" inputmode="numeric" placeholder="6位验证码"></div></div>'+
  '<div class="field section-divider"><span class="small muted">登录IP白名单（IP或网段，逗号/换行分隔，留空不限制）。当前IP：'+esc(j.ip)+' '+esc(j.cc)+'</span><textarea id="c-allow" rows="2">'+esc((st.loginAllow||[]).join('\\n'))+'</textarea>'+
  '<span class="small muted">如被锁在外面：在 Cloudflare 后台 KV 中删除 settings 键即可恢复默认设置。</span></div>'+
  '<div class="bar"><span>二次验证（TOTP）：'+(st.totp?'<b class="okc">已开启</b>':'<span class="muted">未开启</span>')+'</span>'+(st.totp?'<button id="c-totpoff" class="danger">关闭二次验证</button>':'<button id="c-totpon">开启二次验证</button>')+
  '<button id="c-out" class="danger">退出所有设备</button></div></div>'+
  '<div class="card section"><h3>流量与订阅</h3><div class="row"><div class="field"><span class="small muted">IP归属地数据源</span><select id="c-geo"><option value="ipwhois">ipwho.is（HTTPS 加密传输，推荐）</option><option value="ipapi">ip-api.com（支持网络类型标记，IP以明文发送）</option><option value="off">关闭</option></select></div>'+
  '<div class="field"><span class="small muted">节点缓存刷新间隔（小时）</span><input id="c-lc" type="number" value="'+esc(st.linkCacheHours)+'"></div></div></div>'+
  '</div><div><div class="card section"><h3>Telegram 通知</h3><div class="row"><div class="field"><span class="small muted">Bot Token'+(st.tg.tokenSet?'（已设置，留空不修改）':'')+'</span><input id="c-tgt" type="password" autocomplete="off" placeholder="123456789:AA..."></div>'+
  '<div class="field"><span class="small muted">Chat ID（用户/群组ID或 @频道）</span><input id="c-tgc" value="'+esc(st.tg.chat)+'"></div></div>'+
  '<div class="field"><span class="small muted">通知事件</span><div class="bar">'+Object.keys(ev).map(function(k){return '<label><input type="checkbox" data-ev="'+k+'"'+(st.tg.events[k]?' checked':'')+'>'+esc(ev[k])+'</label>'}).join('')+'</div></div>'+
  '<div class="bar"><button id="c-tgtest">发送测试消息</button>'+(st.tg.tokenSet?'<label><input type="checkbox" id="c-tgclr">清除已保存的Token</label>':'')+'</div></div>'+
  '<div class="card section"><h3>监控与报告（由 Cron 每5分钟执行）</h3><div class="row"><div class="field"><label><input type="checkbox" id="c-mon"'+(st.monitor.enabled?' checked':'')+'>离线检测</label></div>'+
  '<div class="field"><span class="small muted">连续失败几次判定离线</span><input id="c-fc" type="number" value="'+esc(st.monitor.failCount)+'"></div>'+
  '<div class="field"><span class="small muted">每日报告时间（面板时区，0-23点）</span><input id="c-rh" type="number" value="'+esc(st.reportHour)+'"></div>'+
  '<div class="field"><span class="small muted">单台服务器日流量告警阈值（GB，0关闭）</span><input id="c-ta" type="number" value="'+esc(st.trafficAlertGB)+'"></div></div><div id="c-health" class="small muted"></div></div>'+
  '</div></div><div class="settings-save"><button class="primary" id="c-save">保存设置</button><span id="c-err" class="err small" role="status"></span></div>';
  $('c-geo').value=st.geo||'ipwhois';
  $('c-localtz').addEventListener('click',function(){$('c-tz').value=browserZone});
  api('/api/health').then(function(h){var ids=Object.keys(h.data);$('c-health').textContent=ids.length?'检测状态：'+ids.map(function(id){var x=h.data[id],s=srvById(id);return (s?s.name:id)+(x.down?' 离线':' 正常')+(x.fails?'(失败'+x.fails+'次)':'')}).join('；'):'尚未运行检测（部署后Cron每5分钟执行）'}).catch(function(){});
  $('c-save').addEventListener('click',function(){
   var events={};document.querySelectorAll('[data-ev]').forEach(function(c){events[c.getAttribute('data-ev')]=c.checked});
   var body={title:val('c-title'),tz:val('c-tz'),sessionHours:Number(val('c-sess')),auditDays:Number(val('c-ad')),totpCode:val('c-adcode'),geo:val('c-geo'),linkCacheHours:Number(val('c-lc')),loginAllow:$('c-allow').value,
    tg:{token:val('c-tgt'),chat:val('c-tgc'),events:events,clearToken:checked('c-tgclr')},monitor:{enabled:checked('c-mon'),failCount:Number(val('c-fc'))},reportHour:Number(val('c-rh')),trafficAlertGB:Number(val('c-ta'))};
   api('/api/settings',{body:body}).then(function(){toast('已保存');$('c-err').textContent='';boot()}).catch(function(e){$('c-err').textContent=e.message});
  });
  $('c-tgtest').addEventListener('click',function(){api('/api/settings/tgtest',{body:{}}).then(function(){toast('测试消息已发送')}).catch(function(e){toast(e.message)})});
  $('c-out').addEventListener('click',function(){if(confirm('退出所有已登录的设备（包括当前）？'))api('/api/logout-all',{body:{}}).then(showLogin)});
  if($('c-totpon'))$('c-totpon').addEventListener('click',totpSetup);
  if($('c-totpoff'))$('c-totpoff').addEventListener('click',function(){
   modal('关闭二次验证','<div class="field"><input type="password" id="t-pw" placeholder="管理密码"></div><div class="field"><input id="t-code" placeholder="当前6位验证码"></div><button class="primary" id="t-off">确认关闭</button> <span class="err small" id="t-err"></span>',true);
   $('t-off').addEventListener('click',function(){api('/api/totp/disable',{body:{password:$('t-pw').value,code:val('t-code')}}).then(function(){closeModal();toast('已关闭');viewSettings()}).catch(function(e){$('t-err').textContent=e.message})});
  });
 }).catch(function(e){if(S.tab==='settings')fail($('view'),e)});
}
function totpSetup(){
 api('/api/totp/setup',{body:{}}).then(function(j){
  modal('开启二次验证','<p class="small">在 Google Authenticator / Microsoft Authenticator / 1Password 等应用中添加账户，手动输入以下密钥（基于时间）：</p><div class="link" style="font-size:16px;letter-spacing:2px">'+esc(j.secret)+'</div>'+
  '<p class="small muted">或复制配置链接：<a data-copy="'+esc(j.uri)+'">复制 otpauth 链接</a></p><div class="field"><input type="password" id="t-pw" autocomplete="current-password" placeholder="管理密码" aria-label="管理密码"></div><div class="bar"><input id="t-code" inputmode="numeric" autocomplete="one-time-code" placeholder="输入应用中显示的6位验证码" aria-label="二次验证码"><button class="primary" id="t-on">验证并开启</button></div><p class="err small" id="t-err"></p>',true);
  $('t-on').addEventListener('click',function(){api('/api/totp/enable',{body:{password:$('t-pw').value,code:val('t-code')}}).then(function(){closeModal();toast('二次验证已开启');viewSettings()}).catch(function(e){$('t-err').textContent=e.message})});
 }).catch(function(e){toast(e.message)});
}

boot();
})();
</script>
</body>
</html>`;
