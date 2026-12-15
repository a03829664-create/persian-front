// تست‌های سرور: node --test test/
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const path = require('node:path');
const os = require('node:os');
const fs = require('node:fs');

const PORT = 18000 + Math.floor(Math.random() * 1000);
const BASE = `http://127.0.0.1:${PORT}`;
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'pf-test-'));
const OWNER = 'mymaster', OWNER_PW = 'owner-pass-123';
let proc;

async function call(method, url, { token, body } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = 'Bearer ' + token;
  const r = await fetch(BASE + url, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  return { status: r.status, json: text ? JSON.parse(text) : null, text };
}
async function login(u, p) { return call('POST', '/api/login', { body: { username: u, password: p } }); }

before(async () => {
  proc = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { ...process.env, PORT: String(PORT), OWNER_USER: OWNER, OWNER_PASS: OWNER_PW, DATA_FILE: path.join(DIR, 'data.sqlite') },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  for (let i = 0; i < 50; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) return; } catch (e) {}
    await new Promise(r => setTimeout(r, 100));
  }
  throw new Error('server did not start');
});
after(() => { if (proc) proc.kill(); fs.rmSync(DIR, { recursive: true, force: true }); });

test('owner logs in with the configured password', async () => {
  const r = await login(OWNER, OWNER_PW);
  assert.equal(r.status, 200);
  assert.equal(r.json.owner, true);
  assert.ok(r.json.token && r.json.token.length >= 32);
  assert.equal(r.json.password, undefined);
  assert.equal(r.json.hash, undefined);
});

test('wrong password is refused without revealing details', async () => {
  const r = await login(OWNER, 'wrong-pass');
  assert.equal(r.status, 401);
  assert.doesNotMatch(r.text, /hash|salt|token/);
});

test('owner can read /api/me', async () => {
  const t = (await login(OWNER, OWNER_PW)).json.token;
  const r = await call('GET', '/api/me', { token: t });
  assert.equal(r.status, 200);
  assert.equal(r.json.owner, true);
  assert.equal(r.json.username, OWNER);
});

test('unauthenticated requests are refused', async () => {
  assert.equal((await call('GET', '/api/me')).status, 401);
  assert.equal((await call('GET', '/api/admins')).status, 401);
  assert.equal((await call('POST', '/api/admin/add', { body: { username: 'x1', password: 'abcdef', name: 'ab' } })).status, 401);
});

test('owner account cannot be re-registered', async () => {
  const r = await call('POST', '/api/register', { body: { username: OWNER, password: 'whatever1', name: 'hacker' } });
  assert.equal(r.status, 409);
});

test('claim endpoint can never create a second owner', async () => {
  const r = await call('POST', '/api/claim', { body: { code: 'anything' } });
  assert.equal(r.status, 409);
});

test('regular player cannot add admins', async () => {
  const reg = await call('POST', '/api/register', { body: { username: 'player1', password: 'player-pass', name: 'بازیکن' } });
  assert.equal(reg.status, 200);
  assert.equal(reg.json.admin, false);
  const r = await call('POST', '/api/admin/add', { token: reg.json.token, body: { username: 'sneaky', password: 'abcdef', name: 'ab' } });
  assert.equal(r.status, 403);
  assert.equal((await call('GET', '/api/admins', { token: reg.json.token })).status, 403);
});

test('owner adds an admin, admin logs in and reads reports', async () => {
  const owner = (await login(OWNER, OWNER_PW)).json.token;
  const add = await call('POST', '/api/admin/add', { token: owner, body: { username: 'helper1', password: 'helper-pass', name: 'یاور' } });
  assert.equal(add.status, 200);
  assert.equal(add.json.admin, true);
  assert.equal(add.json.password, undefined);

  // a report written by a player
  const reg = await call('POST', '/api/register', { body: { username: 'reporter', password: 'reporter-pass', name: 'گزارش‌دهنده' } });
  await call('PUT', '/api/doc?path=feedback/r1', { token: reg.json.token, body: { uid: 'reporter', text: 'باگ' } });

  const adminTok = (await login('helper1', 'helper-pass')).json.token;
  assert.ok(adminTok);
  const me = await call('GET', '/api/me', { token: adminTok });
  assert.equal(me.json.admin, true);
  assert.equal(me.json.owner, false);
  const reports = await call('GET', '/api/list?path=feedback', { token: adminTok });
  assert.equal(reports.status, 200);
  assert.ok(reports.json.some(r => r.uid === 'reporter'));

  const list = await call('GET', '/api/admins', { token: owner });
  assert.ok(list.json.some(a => a.username === 'helper1'));
});

test('admin cannot manage admins', async () => {
  const adminTok = (await login('helper1', 'helper-pass')).json.token;
  assert.equal((await call('POST', '/api/admin/add', { token: adminTok, body: { username: 'other1', password: 'abcdef', name: 'ab' } })).status, 403);
  assert.equal((await call('POST', '/api/admin/remove', { token: adminTok, body: { username: 'helper1' } })).status, 403);
});

test('player cannot read other players reports', async () => {
  const reg = await call('POST', '/api/register', { body: { username: 'nosy', password: 'nosy-pass', name: 'کنجکاو' } });
  const r = await call('GET', '/api/list?path=feedback', { token: reg.json.token });
  assert.equal(r.status, 200);
  assert.ok(!r.json.some(x => x.uid === 'reporter'));
});

test('owner removes admin; admin session and login stop working', async () => {
  const owner = (await login(OWNER, OWNER_PW)).json.token;
  const adminTok = (await login('helper1', 'helper-pass')).json.token;
  const rm = await call('POST', '/api/admin/remove', { token: owner, body: { username: 'helper1' } });
  assert.equal(rm.status, 200);
  assert.equal((await call('GET', '/api/me', { token: adminTok })).status, 401);
  assert.equal((await login('helper1', 'helper-pass')).status, 404);
});

test('owner cannot be removed', async () => {
  const owner = (await login(OWNER, OWNER_PW)).json.token;
  const r = await call('POST', '/api/admin/remove', { token: owner, body: { username: OWNER } });
  assert.equal(r.status, 404);
});

test('login is locked after repeated wrong passwords', async () => {
  for (let i = 0; i < 5; i++) await login('player1', 'bad-pass');
  const r = await login('player1', 'player-pass');
  assert.equal(r.status, 429);
});

test('admin cannot be created with a name that is taken or is the owner', async () => {
  const owner = (await login(OWNER, OWNER_PW)).json.token;
  assert.equal((await call('POST', '/api/admin/add', { token: owner, body: { username: OWNER, password: 'abcdef', name: 'ab' } })).status, 409);
  assert.equal((await call('POST', '/api/admin/add', { token: owner, body: { username: 'player1', password: 'abcdef', name: 'ab' } })).status, 409);
});

test('accounts and admins survive a server restart', async () => {
  const owner = (await login(OWNER, OWNER_PW)).json.token;
  const add = await call('POST', '/api/admin/add', { token: owner, body: { username: 'persist1', password: 'persist-pass', name: 'ماندگار' } });
  assert.equal(add.status, 200);
  proc.kill(); await new Promise(r => proc.once('exit', r));
  proc = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { ...process.env, PORT: String(PORT), OWNER_USER: OWNER, OWNER_PASS: OWNER_PW, DATA_FILE: path.join(DIR, 'data.sqlite') },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  for (let i = 0; i < 50; i++) { try { if ((await fetch(BASE + '/api/health')).ok) break; } catch (e) {} await new Promise(r => setTimeout(r, 100)); }
  const adminLogin = await login('persist1', 'persist-pass');
  assert.equal(adminLogin.status, 200);
  assert.equal(adminLogin.json.admin, true);
  assert.equal((await login(OWNER, OWNER_PW)).json.owner, true);
});
