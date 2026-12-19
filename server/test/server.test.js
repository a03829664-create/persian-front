// تست‌های سرور: npm test
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const path = require('node:path');
const os = require('node:os');
const fs = require('node:fs');

const PORT = 18000 + Math.floor(Math.random() * 1000);
const BASE = `http://127.0.0.1:${PORT}`;
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'pf-test-'));
const DB = path.join(DIR, 'data.sqlite');
const SETUP_CODE = 'test-setup-' + require('crypto').randomBytes(10).toString('hex'); // کد فقط از متغیر محیطی خوانده می‌شود
let proc, logs = '', setupCode = '';
let owner = null;

function start() {
  logs = ''; setupCode = SETUP_CODE;
  proc = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { ...process.env, PORT: String(PORT), DATA_FILE: DB, OWNER_SETUP_CODE: SETUP_CODE }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', d => { logs += d.toString(); });
  proc.stderr.on('data', d => { logs += d.toString(); });
}
async function waitHealth() {
  for (let i = 0; i < 60; i++) { try { if ((await fetch(BASE + '/api/health')).ok) return; } catch (e) {} await new Promise(r => setTimeout(r, 100)); }
  throw new Error('server did not start');
}
async function stop() { if (proc) { proc.kill(); await new Promise(r => proc.once('exit', r)); } }
async function call(method, url, { token, body } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = 'Bearer ' + token;
  const r = await fetch(BASE + url, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  return { status: r.status, json: text ? JSON.parse(text) : null, text };
}
const login = (u, p) => call('POST', '/api/login', { body: { username: u, password: p } });

before(async () => { start(); await waitHealth(); });
after(async () => { await stop(); fs.rmSync(DIR, { recursive: true, force: true }); });

test('first start reads the setup code from the environment, never prints it', async () => {
  assert.ok(setupCode.length >= 16, 'setup code configured');
  assert.ok(!logs.includes(SETUP_CODE), 'setup code must never appear in server logs');
  const s = await call('GET', '/api/owner-status');
  assert.equal(s.json.ownerExists, false);
  assert.equal(s.json.setupOpen, true);
});

test('wrong setup code is refused', async () => {
  const r = await call('POST', '/api/setup', { body: { code: 'wrong-code' } });
  assert.equal(r.status, 403);
});

test('setup creates exactly one owner and returns credentials once', async () => {
  const r = await call('POST', '/api/setup', { body: { code: setupCode } });
  assert.equal(r.status, 200);
  assert.match(r.json.username, /^mgr_[a-z0-9]{6}$/);
  assert.ok(r.json.password.length >= 20);
  owner = r.json;
  const s = await call('GET', '/api/owner-status');
  assert.equal(s.json.ownerExists, true);
  assert.equal(s.json.setupOpen, false);
});

test('setup cannot be repeated, even with the same code', async () => {
  assert.equal((await call('POST', '/api/setup', { body: { code: setupCode } })).status, 409);
  assert.equal((await call('POST', '/api/setup', { body: { code: 'anything' } })).status, 409);
});

test('credentials are never written to the server logs', () => {
  assert.equal(logs.includes(owner.password), false);
  assert.equal(logs.includes(owner.username), false);
});

test('generated owner can log in and is the owner', async () => {
  const r = await login(owner.username, owner.password);
  assert.equal(r.status, 200);
  assert.equal(r.json.owner, true);
  assert.equal(r.json.password, undefined);
});

test('wrong password is refused without revealing secrets', async () => {
  const r = await login(owner.username, 'not-the-password');
  assert.equal(r.status, 401);
  assert.doesNotMatch(r.text, /hash|salt|token/);
});

test('public claim endpoint can never create an owner', async () => {
  assert.equal((await call('POST', '/api/claim', { body: { code: 'x' } })).status, 409);
});

test('public registration never creates an owner', async () => {
  const r = await call('POST', '/api/register', { body: { username: 'player1', password: 'player-pass', name: 'بازیکن' } });
  assert.equal(r.status, 200);
  assert.equal(r.json.owner, false);
  assert.equal(r.json.admin, false);
});

test('player cannot manage admins or read other reports', async () => {
  const reg = await call('POST', '/api/register', { body: { username: 'player2', password: 'player-pass', name: 'بازیکن دو' } });
  assert.equal((await call('POST', '/api/admin/add', { token: reg.json.token, body: { username: 'sneaky', password: 'abcdef', name: 'ab' } })).status, 403);
  assert.equal((await call('GET', '/api/admins', { token: reg.json.token })).status, 403);
});

test('owner adds an admin; admin reads reports but cannot manage admins', async () => {
  const ownerTok = (await login(owner.username, owner.password)).json.token;
  const add = await call('POST', '/api/admin/add', { token: ownerTok, body: { username: 'helper1', password: 'helper-pass', name: 'یاور' } });
  assert.equal(add.status, 200);
  assert.equal(add.json.password, undefined);
  const reg = await call('POST', '/api/register', { body: { username: 'reporter', password: 'reporter-pass', name: 'گزارش‌دهنده' } });
  await call('PUT', '/api/doc?path=feedback/r1', { token: reg.json.token, body: { uid: 'reporter', text: 'باگ' } });
  const adminTok = (await login('helper1', 'helper-pass')).json.token;
  const reports = await call('GET', '/api/list?path=feedback', { token: adminTok });
  assert.ok(reports.json.some(r => r.uid === 'reporter'));
  assert.equal((await call('POST', '/api/admin/add', { token: adminTok, body: { username: 'other1', password: 'abcdef', name: 'ab' } })).status, 403);
});

test('owner removes admin; the removed admin is signed out and cannot manage', async () => {
  const ownerTok = (await login(owner.username, owner.password)).json.token;
  const adminTok = (await login('helper1', 'helper-pass')).json.token;
  assert.equal((await call('POST', '/api/admin/remove', { token: ownerTok, body: { username: 'helper1' } })).status, 200);
  assert.equal((await call('GET', '/api/me', { token: adminTok })).status, 401);
  assert.equal((await login('helper1', 'helper-pass')).status, 404);
});

test('owner cannot be removed', async () => {
  const ownerTok = (await login(owner.username, owner.password)).json.token;
  assert.equal((await call('POST', '/api/admin/remove', { token: ownerTok, body: { username: owner.username } })).status, 404);
});

test('login locks after repeated wrong passwords', async () => {
  for (let i = 0; i < 5; i++) await login('player1', 'bad-pass');
  assert.equal((await login('player1', 'player-pass')).status, 429);
});

test('owner and admins survive a restart; setup stays closed', async () => {
  const ownerTok = (await login(owner.username, owner.password)).json.token;
  assert.equal((await call('POST', '/api/admin/add', { token: ownerTok, body: { username: 'persist1', password: 'persist-pass', name: 'ماندگار' } })).status, 200);
  await stop(); start(); await waitHealth();
  assert.ok(!logs.includes(SETUP_CODE), 'setup code is never printed, even after restart');
  assert.equal((await login(owner.username, owner.password)).json.owner, true);
  assert.equal((await login('persist1', 'persist-pass')).json.admin, true);
  assert.equal((await call('POST', '/api/setup', { body: { code: 'x' } })).status, 409);
});

test('display names: valid English and Persian names are accepted, invalid ones refused with Persian messages', async () => {
  const cases = [
    ['Mohamad_Good', true], ['محمد', true], ['علی رضا', true], ['گزارش‌دهنده', true], ['Ali 2', true], ['  spaced   name  ', true],
    ['a', false], ['', false], ['   ', false], ['x'.repeat(21), false], ['<script>', false], ['name;drop', false],
  ];
  for (const [name, ok] of cases) {
    const u = 'nm' + Math.random().toString(36).slice(2, 8);
    const r = await call('POST', '/api/register', { body: { username: u, password: 'name-pass-1', name } });
    if (ok) {
      assert.equal(r.status, 200, `accepts ${JSON.stringify(name)}`);
      assert.equal(r.json.name, name.replace(/\s+/g, ' ').trim(), 'name is trimmed');
    } else {
      assert.equal(r.status, 400, `refuses ${JSON.stringify(name)}`);
      assert.match(r.json.error, /نام نمایشی/);
    }
  }
});

test('players change display name; username, password, role and data stay the same', async () => {
  const u = 'chg' + Math.random().toString(36).slice(2, 7), pw = 'chg-pass-1';
  assert.equal((await call('POST', '/api/register', { body: { username: u, password: pw, name: 'قدیمی' } })).status, 200);
  const tok = (await login(u, pw)).json.token;
  const before = (await call('GET', '/api/me', { token: tok })).json;
  assert.equal(before.name, 'قدیمی');
  assert.equal((await call('POST', '/api/me/name', { body: { name: 'جدید' } })).status, 401, 'needs a session');
  assert.equal((await call('POST', '/api/me/name', { token: tok, body: { name: 'a' } })).status, 400);
  const bad = await call('POST', '/api/me/name', { token: tok, body: { name: '<b>x</b>' } });
  assert.equal(bad.status, 400); assert.match(bad.json.error, /نام نمایشی/);
  const ok = await call('POST', '/api/me/name', { token: tok, body: { name: '  نام   جدید  ' } });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.name, 'نام جدید');
  assert.equal(ok.json.username, u, 'login username unchanged');
  assert.equal(ok.json.owner, false); assert.equal(ok.json.admin, false);
  assert.equal((await call('POST', '/api/me/name', { token: tok, body: { name: 'سریع' } })).status, 429, 'rapid repeat refused');
  await new Promise(r => setTimeout(r, 3100));
  const me = (await call('GET', '/api/me', { token: tok })).json;
  assert.equal(me.name, 'نام جدید');
  assert.equal((await login(u, pw)).status, 200, 'password unchanged');
  await stop(); start(); await waitHealth();
  const after = (await login(u, pw)).json;
  assert.equal(after.name, 'نام جدید', 'name survives restart');
  assert.equal(after.username, u);
});

test('removed admin and deleted document stay removed after a restart (incremental writes)', async () => {
  const ownerTok = (await login(owner.username, owner.password)).json.token;
  assert.equal((await call('POST', '/api/admin/add', { token: ownerTok, body: { username: 'gone1', password: 'gone-pass-1', name: 'حذفی' } })).status, 200);
  assert.equal((await call('PUT', '/api/doc?path=' + encodeURIComponent('matches/del-doc-1'), { token: ownerTok, body: { v: 1 } })).status, 200);
  assert.equal((await call('POST', '/api/admin/remove', { token: ownerTok, body: { username: 'gone1' } })).status, 200);
  assert.equal((await call('DELETE', '/api/doc?path=' + encodeURIComponent('matches/del-doc-1'), { token: ownerTok })).status, 200);
  await stop(); start(); await waitHealth();
  assert.notEqual((await login('gone1', 'gone-pass-1')).status, 200, 'removed admin cannot log in');
  const ownerTok2 = (await login(owner.username, owner.password)).json.token;
  assert.equal((await call('GET', '/api/doc?path=' + encodeURIComponent('matches/del-doc-1'), { token: ownerTok2 })).json.data, null, 'deleted doc stays deleted');
  assert.equal((await login(owner.username, owner.password)).json.owner, true, 'owner untouched');
});

test('inbox: owner sees every message and can reply; players see only their own and cannot reply', async () => {
  const ownerTok = (await login(owner.username, owner.password)).json.token;
  const a = await call('POST', '/api/register', { body: { username: 'inboxp1', password: 'inbox-pass-1', name: 'نامه‌نگار' } });
  const b = await call('POST', '/api/register', { body: { username: 'inboxp2', password: 'inbox-pass-2', name: 'دیگری' } });
  assert.equal(a.status, 200); assert.equal(b.status, 200);
  assert.equal((await call('PUT', '/api/doc?path=feedback/in-a1', { token: a.json.token, body: { id: 'in-a1', uid: 'inboxp1', text: 'پیام اول', at: 1 } })).status, 200);
  assert.equal((await call('PUT', '/api/doc?path=feedback/in-b1', { token: b.json.token, body: { id: 'in-b1', uid: 'inboxp2', text: 'پیام دوم', at: 2 } })).status, 200);

  const all = await call('GET', '/api/list?path=feedback', { token: ownerTok });
  assert.ok(all.json.some(r => r.id === 'in-a1') && all.json.some(r => r.id === 'in-b1'), 'owner sees all messages');
  const mine = await call('GET', '/api/list?path=feedback', { token: a.json.token });
  assert.deepEqual(mine.json.map(r => r.id), ['in-a1'], 'player sees only own message');

  // a player cannot edit an existing message, not even their own, to add a reply
  assert.equal((await call('PUT', '/api/doc?path=feedback/in-a1', { token: a.json.token, body: { id: 'in-a1', uid: 'inboxp1', text: 'پیام اول', reply: 'خودم جواب دادم' } })).status, 403);
  assert.equal((await call('PUT', '/api/doc?path=feedback/in-a1', { token: b.json.token, body: { id: 'in-a1', uid: 'inboxp1', text: 'x', reply: 'y' } })).status, 403);

  // the owner replies; the player sees the reply
  const rep = await call('PUT', '/api/doc?path=feedback/in-a1', { token: ownerTok, body: { id: 'in-a1', uid: 'inboxp1', text: 'پیام اول', reply: 'ممنون', status: 'replied', at: 1 } });
  assert.equal(rep.status, 200);
  const after = await call('GET', '/api/list?path=feedback', { token: a.json.token });
  assert.equal(after.json[0].reply, 'ممنون');

  // profiles: anyone signed in can read; only the owner of the profile can write it
  assert.equal((await call('PUT', '/api/doc?path=profiles/inboxp1', { token: a.json.token, body: { uid: 'inboxp1', avatar: '🦁', bio: 'سلام' } })).status, 200);
  assert.equal((await call('PUT', '/api/doc?path=profiles/inboxp1', { token: b.json.token, body: { uid: 'inboxp1', bio: 'دستکاری' } })).status, 403);
  const pr = await call('GET', '/api/doc?path=profiles/inboxp1');
  assert.equal(pr.json.data.bio, 'سلام');
  assert.equal(pr.status, 200);
});

test('global chat: signed-in players post and reply; the server sets author and time, enforces limits, and only staff change messages', async () => {
  const ownerTok = (await login(owner.username, owner.password)).json.token;
  const a = await call('POST', '/api/register', { body: { username: 'chatp1', password: 'chat-pass-1', name: 'گفتگوگر یک' } });
  const b = await call('POST', '/api/register', { body: { username: 'chatp2', password: 'chat-pass-2', name: 'گفتگوگر دو' } });
  assert.equal(a.status, 200); assert.equal(b.status, 200);

  // anonymous users cannot post or read
  assert.equal((await call('PUT', '/api/doc?path=chat/c-anon', { body: { text: 'سلام' } })).status, 403);
  assert.equal((await call('GET', '/api/list?path=chat')).status, 403);

  // a post is stamped with the real author and name, whatever the body claims
  const p1 = await call('PUT', '/api/doc?path=chat/c1', { token: a.json.token, body: { text: '  سلام به همه  ', uid: 'someone-else', name: 'جعلی', at: 1 } });
  assert.equal(p1.status, 200);
  const list1 = await call('GET', '/api/list?path=chat', { token: b.json.token });
  const m1 = list1.json.find(m => m.id === 'c1');
  assert.ok(m1, 'the other player sees the message');
  assert.equal(m1.uid, 'chatp1'); assert.equal(m1.name, 'گفتگوگر یک'); assert.equal(m1.text, 'سلام به همه');
  assert.ok(m1.at > 1000, 'time is set by the server');

  // cooldown: an immediate second post is refused
  const quick = await call('PUT', '/api/doc?path=chat/c2', { token: a.json.token, body: { text: 'زود' } });
  assert.equal(quick.status, 429);
  await new Promise(r => setTimeout(r, 2100));

  // empty and too long messages are refused
  assert.equal((await call('PUT', '/api/doc?path=chat/c3', { token: a.json.token, body: { text: '   ' } })).status, 400);
  await new Promise(r => setTimeout(r, 2100));
  assert.equal((await call('PUT', '/api/doc?path=chat/c4', { token: a.json.token, body: { text: 'ا'.repeat(301) } })).status, 400);
  await new Promise(r => setTimeout(r, 2100));

  // a reply keeps a short quote of the message it answers
  const rep = await call('PUT', '/api/doc?path=chat/c5', { token: b.json.token, body: { text: 'سلام به تو', replyTo: { id: 'c1', name: 'گفتگوگر یک', text: 'سلام به همه'.repeat(50) } } });
  assert.equal(rep.status, 200);
  const m5 = (await call('GET', '/api/list?path=chat', { token: a.json.token })).json.find(m => m.id === 'c5');
  assert.equal(m5.replyTo.id, 'c1'); assert.ok(m5.replyTo.text.length <= 120);

  // players cannot change or delete an existing message, not even their own; the owner can
  assert.equal((await call('PUT', '/api/doc?path=chat/c1', { token: a.json.token, body: { text: 'ویرایش' } })).status, 403);
  assert.equal((await call('DELETE', '/api/doc?path=chat/c1', { token: b.json.token })).status, 403);
  assert.equal((await call('DELETE', '/api/doc?path=chat/c1', { token: ownerTok })).status, 200);
  const after = (await call('GET', '/api/list?path=chat', { token: a.json.token })).json;
  assert.ok(!after.some(m => m.id === 'c1'), 'deleted by staff');
  assert.ok(after.some(m => m.id === 'c5'), 'other messages stay');
});

test('chat reports: players report once, only staff see and dismiss reports; the reporter is set by the server', async () => {
  const ownerTok = (await login(owner.username, owner.password)).json.token;
  const a = await call('POST', '/api/register', { body: { username: 'reportp1', password: 'report-pass-1', name: 'گزارش‌دهنده' } });
  const b = await call('POST', '/api/register', { body: { username: 'reportp2', password: 'report-pass-2', name: 'گزارش‌شده' } });
  assert.equal(a.status, 200); assert.equal(b.status, 200);
  assert.equal((await call('PUT', '/api/doc?path=chat/rc1', { token: b.json.token, body: { text: 'پیام بد' } })).status, 200);

  // anonymous report refused; a report on a missing message is refused
  assert.equal((await call('PUT', '/api/doc?path=chatreport/rc1--x', { body: { msgId: 'rc1', reason: 'اسپم' } })).status, 403);
  assert.equal((await call('PUT', '/api/doc?path=chatreport/nope--reportp1', { token: a.json.token, body: { msgId: 'nope', reason: 'اسپم' } })).status, 404);

  // a player reports; the reporter is the signed-in user; an unknown reason becomes «سایر»
  const r1 = await call('PUT', '/api/doc?path=chatreport/rc1--reportp1', { token: a.json.token, body: { msgId: 'rc1', reason: 'اسپم', uid: 'someone-else' } });
  assert.equal(r1.status, 200);
  assert.equal((await call('PUT', '/api/doc?path=chatreport/rc1--reportp1', { token: a.json.token, body: { msgId: 'rc1', reason: 'اسپم' } })).status, 409, 'one report per player');
  assert.equal((await call('PUT', '/api/doc?path=chatreport/rc1--reportp2', { token: b.json.token, body: { msgId: 'rc1', reason: 'دلخواه' } })).status, 200);

  // players cannot read the report list; staff can
  assert.deepEqual((await call('GET', '/api/list?path=chatreport', { token: a.json.token })).json, []);
  const rs = (await call('GET', '/api/list?path=chatreport', { token: ownerTok })).json;
  const mine = rs.find(r => r.id === 'rc1--reportp1');
  assert.ok(mine, 'staff sees the report'); assert.equal(mine.uid, 'reportp1'); assert.equal(mine.reason, 'اسپم');
  assert.equal(rs.find(r => r.id === 'rc1--reportp2').reason, 'سایر');

  // players cannot dismiss reports; staff can
  assert.equal((await call('DELETE', '/api/doc?path=chatreport/rc1--reportp1', { token: a.json.token })).status, 403);
  assert.equal((await call('DELETE', '/api/doc?path=chatreport/rc1--reportp1', { token: ownerTok })).status, 200);
});

test('chat mute: staff mute a player for a limited time; muted players cannot post; staff and owners cannot be muted', async () => {
  const ownerTok = (await login(owner.username, owner.password)).json.token;
  const a = await call('POST', '/api/register', { body: { username: 'mutep1', password: 'mute-pass-1', name: 'سکوت‌شده' } });
  const b = await call('POST', '/api/register', { body: { username: 'mutep2', password: 'mute-pass-2', name: 'ناظر' } });
  assert.equal(a.status, 200); assert.equal(b.status, 200);
  // only staff can mute
  assert.equal((await call('PUT', '/api/doc?path=chatmute/mutep1', { token: b.json.token, body: { minutes: 5 } })).status, 403);
  // owner cannot be muted; unknown accounts are refused
  assert.equal((await call('PUT', '/api/doc?path=chatmute/' + owner.username, { token: ownerTok, body: { minutes: 5 } })).status, 403);
  assert.equal((await call('PUT', '/api/doc?path=chatmute/nobody-here', { token: ownerTok, body: { minutes: 5 } })).status, 404);
  // the owner mutes player 1 for 60 minutes; the player cannot post
  assert.equal((await call('PUT', '/api/doc?path=chatmute/mutep1', { token: ownerTok, body: { minutes: 60 } })).status, 200);
  const blocked = await call('PUT', '/api/doc?path=chat/mute-try', { token: a.json.token, body: { text: 'سلام' } });
  assert.equal(blocked.status, 403); assert.match(blocked.json.error, /موقتاً بسته است/);
  // players cannot read the mute list; staff can
  assert.deepEqual((await call('GET', '/api/list?path=chatmute', { token: a.json.token })).json, []);
  assert.ok((await call('GET', '/api/list?path=chatmute', { token: ownerTok })).json.some(m => m.id === 'mutep1'));
  // lifting the mute (staff delete) lets the player post again
  assert.equal((await call('DELETE', '/api/doc?path=chatmute/mutep1', { token: ownerTok })).status, 200);
  assert.equal((await call('PUT', '/api/doc?path=chat/mute-ok', { token: a.json.token, body: { text: 'برگشتم' } })).status, 200);
});

test('profiles: invalid bio, avatar, name or username are rejected; others cannot edit a profile', async () => {
  const A = await call('POST', '/api/register', { body: { username: 'pvala', password: 'pval-pass-a', name: 'الف الف' } });
  const B = await call('POST', '/api/register', { body: { username: 'pvalb', password: 'pval-pass-b', name: 'بای بی' } });
  const ta = A.json.token, tb = B.json.token;
  const put = (tok, p, body) => call('PUT', '/api/doc?path=' + p, { token: tok, body });
  const ok = await put(ta, 'profiles/pvala', { bio: 'سلام', avatar: '🦁', name: 'الف الف' });
  assert.equal(ok.status, 200);
  const got = (await call('GET', '/api/doc?path=profiles/pvala')).json.data;
  assert.equal(got.bio, 'سلام'); assert.equal(got.avatar, '🦁'); assert.equal(got.uid, 'pvala');
  assert.equal((await put(ta, 'profiles/pvala', { bio: 'x'.repeat(161) })).status, 400, 'bio over 160 chars');
  assert.equal((await put(ta, 'profiles/pvala', { bio: 'خوب\u0007' })).status, 400, 'control character in bio');
  assert.equal((await put(ta, 'profiles/pvala', { avatar: '<img src=x>' })).status, 400, 'avatar outside the list');
  assert.equal((await put(ta, 'profiles/pvala', { name: 'ا' })).status, 400, 'name too short');
  assert.equal((await put(ta, 'profiles/pvala', { username: 'Bad Name' })).status, 400, 'username format');
  assert.equal((await put(ta, 'profiles/pvala', ['array'])).status, 400, 'array body');
  assert.equal((await put(ta, 'profiles/pvala', { bio: 'ok', evil: '<b>' })).status, 200, 'unknown fields are dropped');
  assert.equal(((await call('GET', '/api/doc?path=profiles/pvala')).json.data).evil, undefined);
  assert.equal((await put(ta, 'profiles/pvala', { username: 'pval_a' })).status, 200);
  assert.equal((await put(tb, 'profiles/pvalb', { username: 'pval_a' })).status, 409, 'username already taken');
  assert.equal((await put(tb, 'profiles/pvala', { bio: 'hijack' })).status, 403, 'cannot edit another profile');
});

test('feedback: the server sets the author; only the author and staff read a feedback item directly', async () => {
  const A = await call('POST', '/api/register', { body: { username: 'fbxa', password: 'fbx-pass-a', name: 'ثا ثا' } });
  const B = await call('POST', '/api/register', { body: { username: 'fbxb', password: 'fbx-pass-b', name: 'جیم جیم' } });
  assert.equal((await call('PUT', '/api/doc?path=feedback/fbx1', { token: A.json.token, body: { text: 'سلام', uid: 'someone-else' } })).status, 200);
  const doc = (await call('GET', '/api/doc?path=feedback/fbx1', { token: A.json.token })).json.data;
  assert.equal(doc.uid, 'fbxa', 'uid is forced to the signed-in author');
  assert.equal((await call('GET', '/api/doc?path=feedback/fbx1', { token: B.json.token })).status, 403, 'another player cannot read it');
  assert.equal((await call('GET', '/api/doc?path=feedback/fbx1')).status, 403, 'anonymous cannot read it');
  const ownerTok = (await login(owner.username, owner.password)).json.token;
  assert.equal((await call('GET', '/api/doc?path=feedback/fbx1', { token: ownerTok })).status, 200, 'owner can read it');
});
