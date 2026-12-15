// پرشین فرانت — سرور حساب و مدیریت
// اجرا: OWNER_USER=مالک OWNER_PASS=رمز_قوی node server.js
// فقط یک مالک دائمی دارد (از متغیر محیطی). مالک می‌تواند مدیر اضافه و حذف کند.
const http = require('http'), path = require('path'), crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const PORT = process.env.PORT || 8080;
const DATA = process.env.DATA_FILE || path.join(__dirname, 'data.sqlite');
const OWNER_USER = (process.env.OWNER_USER || '').toLowerCase();
const OWNER_PASS = process.env.OWNER_PASS || '';
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';
const MAX_BODY = 1024 * 1024;
const SESSION_MS = 7 * 24 * 3600 * 1000;
const MAX_FAILS = 5, LOCK_MS = 15 * 60 * 1000;

if (!/^[a-z0-9_]{3,16}$/.test(OWNER_USER) || OWNER_PASS.length < 8) {
  console.error('تنظیم مالک ناقص است: OWNER_USER (۳ تا ۱۶ حرف انگلیسی، عدد یا _) و OWNER_PASS (حداقل ۸ حرف) لازم است.');
  process.exit(1);
}

const db = new DatabaseSync(DATA);
db.exec('PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS accounts (username TEXT PRIMARY KEY, salt TEXT, hash TEXT, name TEXT, owner INTEGER, admin INTEGER); CREATE TABLE IF NOT EXISTS docs (path TEXT PRIMARY KEY, value TEXT);');
const store = { docs: {}, accounts: {} };
for (const r of db.prepare('SELECT * FROM accounts').all()) store.accounts[r.username] = { salt: r.salt, hash: r.hash, name: r.name, owner: !!r.owner, admin: !!r.admin };
for (const r of db.prepare('SELECT * FROM docs').all()) store.docs[r.path] = JSON.parse(r.value);
// هر تغییر در یک تراکنش ذخیره می‌شود؛ حساب‌ها و داده‌ها بعد از ری‌استارت باقی می‌مانند
function save() {
  db.exec('BEGIN');
  try {
    db.exec('DELETE FROM accounts; DELETE FROM docs;');
    const ia = db.prepare('INSERT INTO accounts (username, salt, hash, name, owner, admin) VALUES (?,?,?,?,?,?)');
    for (const [u, a] of Object.entries(store.accounts)) ia.run(u, a.salt, a.hash, a.name, a.owner ? 1 : 0, a.admin ? 1 : 0);
    const id = db.prepare('INSERT INTO docs (path, value) VALUES (?,?)');
    for (const [k, v] of Object.entries(store.docs)) id.run(k, JSON.stringify(v));
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
}
const hashPw = (pw, salt) => crypto.pbkdf2Sync(pw, salt, 120000, 32, 'sha256').toString('hex');
function setAccount(u, pw, name, role) {
  const salt = crypto.randomBytes(16).toString('hex');
  store.accounts[u] = { salt, hash: hashPw(pw, salt), name, owner: role === 'owner', admin: role === 'admin' };
}
// مالک دائمی: هر بار که سرور اجرا می‌شود از متغیرهای محیطی ساخته می‌شود
setAccount(OWNER_USER, OWNER_PASS, 'مدیر', 'owner');
save();

const sessions = new Map(); // token -> { u, exp }
const fails = new Map();    // username -> { n, until }

function userOf(req) {
  const t = (req.headers.authorization || '').replace(/^Bearer /, '');
  const s = sessions.get(t);
  if (!s) return null;
  if (s.exp < Date.now()) { sessions.delete(t); return null; }
  const acc = store.accounts[s.u];
  if (!acc) return null;
  return { username: s.u, owner: !!acc.owner, admin: !!acc.admin, staff: !!(acc.owner || acc.admin) };
}
function newSession(u) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { u, exp: Date.now() + SESSION_MS });
  return token;
}
function dropSessions(u) { for (const [t, s] of sessions) if (s.u === u) sessions.delete(t); }
function validPath(p) { return typeof p === 'string' && p.length < 300 && /^[A-Za-z0-9_\-.\/]+$/.test(p) && !p.includes('..') && !p.startsWith('/') && !p.endsWith('/'); }
function canRead(user, p) {
  if (p === 'scores' || p.startsWith('scores/') || p === 'profiles' || p.startsWith('profiles/')) return true;
  return !!user;
}
function canWrite(user, p, ex) {
  if (!user) return false;
  const seg = p.split('/');
  const existing = ex !== undefined;
  if (seg[0] === 'scores' && seg.length === 2) return seg[1] === user.username;
  if (seg[0] === 'profiles' && seg.length === 2) return seg[1] === user.username;
  if (seg[0] === 'matches') return true;
  if (seg[0] === 'feedback' && seg.length === 2) return existing ? user.staff : true;
  if (seg[0] === 'unposts' && seg.length === 2) return existing ? (user.staff || ex.uid === user.username) : true;
  return false;
}
function listRows(user, p) {
  const prefix = p + '/';
  const rows = Object.keys(store.docs).filter(k => k.startsWith(prefix) && !k.slice(prefix.length).includes('/')).map(k => store.docs[k]);
  if (p === 'feedback' && !(user && user.staff)) return rows.filter(r => user && r.uid === user.username);
  return rows;
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(new Error('big')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': CORS_ORIGIN, 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS', 'Cache-Control': 'no-store' });
  res.end(obj === undefined ? '' : JSON.stringify(obj));
}
const clean = u => String(u || '').toLowerCase().trim();
const publicAcc = (u) => { const a = store.accounts[u]; return { username: u, name: a.name, owner: !!a.owner, admin: !!a.admin }; };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.searchParams.get('path');
  if (req.method === 'OPTIONS') return send(res, 204);
  try {
    if (url.pathname === '/api/health') return send(res, 200, { ok: true });

    if (url.pathname === '/api/register' && req.method === 'POST') {
      const b = await readBody(req);
      const u = clean(b.username), pw = String(b.password || ''), name = String(b.name || '').trim().slice(0, 20);
      if (!/^[a-z0-9_]{3,16}$/.test(u)) return send(res, 400, { error: 'نام کاربری فقط حروف انگلیسی، عدد و _ با ۳ تا ۱۶ حرف' });
      if (u === OWNER_USER) return send(res, 409, { error: 'این نام کاربری گرفته شده' });
      if (pw.length < 6) return send(res, 400, { error: 'رمز حداقل ۶ حرف باشد' });
      if (name.length < 2) return send(res, 400, { error: 'نام نمایشی کوتاه است' });
      if (store.accounts[u]) return send(res, 409, { error: 'این نام کاربری گرفته شده' });
      setAccount(u, pw, name, 'player'); store.docs['profiles/' + u] = { uid: u, name, username: u, at: Date.now() }; save();
      return send(res, 200, { token: newSession(u), ...publicAcc(u) });
    }

    if (url.pathname === '/api/login' && req.method === 'POST') {
      const b = await readBody(req);
      const u = clean(b.username), acc = store.accounts[u];
      const f = fails.get(u);
      if (f && f.until > Date.now()) return send(res, 429, { error: 'چند بار رمز اشتباه وارد شد؛ ۱۵ دقیقه بعد دوباره امتحان کن' });
      if (!acc) return send(res, 404, { error: 'این حساب وجود ندارد' });
      if (hashPw(String(b.password || ''), acc.salt) !== acc.hash) {
        const base = f && !(f.until && f.until <= Date.now()) ? f.n : 0, n = base + 1;
        fails.set(u, { n, until: n >= MAX_FAILS ? Date.now() + LOCK_MS : 0 });
        return send(res, 401, { error: 'نام کاربری یا رمز اشتباه است' });
      }
      fails.delete(u);
      return send(res, 200, { token: newSession(u), ...publicAcc(u) });
    }

    if (url.pathname === '/api/me') {
      const user = userOf(req); if (!user) return send(res, 401, { error: 'وارد نشده‌ای' });
      return send(res, 200, publicAcc(user.username));
    }

    if (url.pathname === '/api/logout' && req.method === 'POST') {
      const t = (req.headers.authorization || '').replace(/^Bearer /, ''); sessions.delete(t);
      return send(res, 200, { ok: true });
    }

    // مدیریت مدیرها: فقط مالک
    if (url.pathname.startsWith('/api/admin')) {
      const user = userOf(req);
      if (!user) return send(res, 401, { error: 'اول وارد شو' });
      if (!user.owner) return send(res, 403, { error: 'فقط مالک می‌تواند مدیر تعیین کند' });
      if (url.pathname === '/api/admins' && req.method === 'GET') {
        return send(res, 200, Object.keys(store.accounts).filter(u => store.accounts[u].admin).map(publicAcc));
      }
      if (url.pathname === '/api/admin/add' && req.method === 'POST') {
        const b = await readBody(req);
        const u = clean(b.username), pw = String(b.password || ''), name = String(b.name || '').trim().slice(0, 20);
        if (!/^[a-z0-9_]{3,16}$/.test(u)) return send(res, 400, { error: 'نام کاربری فقط حروف انگلیسی، عدد و _ با ۳ تا ۱۶ حرف' });
        if (u === OWNER_USER) return send(res, 409, { error: 'این حساب مالک است' });
        if (pw.length < 6) return send(res, 400, { error: 'رمز حداقل ۶ حرف باشد' });
        if (name.length < 2) return send(res, 400, { error: 'نام نمایشی کوتاه است' });
        if (store.accounts[u]) return send(res, 409, { error: 'این نام کاربری گرفته شده' });
        setAccount(u, pw, name, 'admin'); save();
        return send(res, 200, publicAcc(u));
      }
      if (url.pathname === '/api/admin/remove' && req.method === 'POST') {
        const b = await readBody(req);
        const u = clean(b.username), acc = store.accounts[u];
        if (!acc || !acc.admin) return send(res, 404, { error: 'این مدیر پیدا نشد' });
        if (acc.owner) return send(res, 403, { error: 'مالک را نمی‌توان حذف کرد' });
        delete store.accounts[u]; dropSessions(u); save();
        return send(res, 200, { ok: true });
      }
      return send(res, 404, { error: 'پیدا نشد' });
    }

    if (url.pathname === '/api/claim' && req.method === 'POST') {
      return send(res, 409, { error: 'مالک از تنظیمات سرور تعیین شده و قابل تغییر نیست' });
    }

    if (url.pathname === '/api/doc') {
      if (!validPath(p)) return send(res, 400, { error: 'مسیر نامعتبر' });
      const user = userOf(req);
      if (req.method === 'GET') {
        if (!canRead(user, p)) return send(res, 403, { error: 'دسترسی نداری' });
        return send(res, 200, { data: store.docs[p] === undefined ? null : store.docs[p] });
      }
      if (req.method === 'PUT') {
        if (!canWrite(user, p, store.docs[p])) return send(res, 403, { error: 'دسترسی نداری' });
        store.docs[p] = await readBody(req); save();
        return send(res, 200, { ok: true });
      }
      if (req.method === 'DELETE') {
        if (!canWrite(user, p, store.docs[p] || {})) return send(res, 403, { error: 'دسترسی نداری' });
        delete store.docs[p]; save();
        return send(res, 200, { ok: true });
      }
    }

    if (url.pathname === '/api/list' && req.method === 'GET') {
      if (!validPath(p)) return send(res, 400, { error: 'مسیر نامعتبر' });
      const user = userOf(req);
      if (!canRead(user, p)) return send(res, 403, { error: 'دسترسی نداری' });
      return send(res, 200, listRows(user, p));
    }

    send(res, 404, { error: 'پیدا نشد' });
  } catch (e) {
    send(res, 400, { error: 'درخواست نامعتبر' });
  }
});
module.exports = { server };
if (require.main === module) server.listen(PORT, () => console.log('سرور پرشین فرانت روی پورت ' + PORT + ' اجرا شد'));
