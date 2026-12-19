// پرشین فرانت — سرور حساب و مدیریت
// اجرا: node server.js
// مالک در اولین راه‌اندازی ساخته می‌شود. کد راه‌اندازی فقط از متغیر محیطی OWNER_SETUP_CODE خوانده می‌شود (هرگز در لاگ چاپ نمی‌شود).
// با آن کد، سایت یک نام کاربری و رمز تصادفی نشان می‌دهد (فقط یک بار). بعد از ساخت مالک راه‌اندازی برای همیشه بسته است.
const http = require('http'), path = require('path'), crypto = require('crypto');
const DATABASE_URL = process.env.DATABASE_URL || '';
const DATA = process.env.DATA_FILE || path.join(__dirname, 'data.sqlite');
const { DatabaseSync } = DATABASE_URL ? { DatabaseSync: null } : require('node:sqlite');
const PORT = process.env.PORT || 8080;
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';
const MAX_BODY = 1024 * 1024;
const SESSION_MS = 7 * 24 * 3600 * 1000;
const MAX_FAILS = 5, LOCK_MS = 15 * 60 * 1000;
const ALNUM = 'abcdefghijklmnopqrstuvwxyz0123456789';

const store = { docs: {}, accounts: {}, meta: {} };
let pool = null, sqlite = null;
async function openStore() {
  if (DATABASE_URL) {
    const { Pool } = require('pg');
    const local = /localhost|127\.0\.0\.1/.test(DATABASE_URL);
    pool = new Pool({ connectionString: DATABASE_URL, max: 3, ssl: local ? false : { rejectUnauthorized: false } });
    await pool.query('CREATE TABLE IF NOT EXISTS accounts (username TEXT PRIMARY KEY, salt TEXT, hash TEXT, name TEXT, owner BOOLEAN, admin BOOLEAN); CREATE TABLE IF NOT EXISTS docs (path TEXT PRIMARY KEY, value TEXT); CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);');
    for (const r of (await pool.query('SELECT * FROM accounts')).rows) store.accounts[r.username] = { salt: r.salt, hash: r.hash, name: r.name, owner: !!r.owner, admin: !!r.admin };
    for (const r of (await pool.query('SELECT * FROM docs')).rows) store.docs[r.path] = JSON.parse(r.value);
    for (const r of (await pool.query('SELECT * FROM meta')).rows) store.meta[r.key] = r.value;
  } else {
    sqlite = new DatabaseSync(DATA);
    sqlite.exec('PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS accounts (username TEXT PRIMARY KEY, salt TEXT, hash TEXT, name TEXT, owner INTEGER, admin INTEGER); CREATE TABLE IF NOT EXISTS docs (path TEXT PRIMARY KEY, value TEXT); CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);');
    for (const r of sqlite.prepare('SELECT * FROM accounts').all()) store.accounts[r.username] = { salt: r.salt, hash: r.hash, name: r.name, owner: !!r.owner, admin: !!r.admin };
    for (const r of sqlite.prepare('SELECT * FROM docs').all()) store.docs[r.path] = JSON.parse(r.value);
    for (const r of sqlite.prepare('SELECT * FROM meta').all()) store.meta[r.key] = r.value;
  }
}
// هر تغییر در صف نوشتن قرار می‌گیرد و به ترتیب انجام می‌شود
let writeChain = Promise.resolve();
function save() {
  writeChain = writeChain.then(writeAll).catch(e => console.error('خطا در ذخیره‌سازی:', e.message));
  return writeChain;
}
// فقط ردیف‌های تغییرکرده نوشته می‌شوند (upsert)؛ هیچ جدولی به‌طور کامل پاک نمی‌شود
const persisted = { accounts: new Map(), docs: new Map(), meta: new Map() };
const fingerprint = v => sha(JSON.stringify(v));
function snapshotPersisted() {
  for (const [u, a] of Object.entries(store.accounts)) persisted.accounts.set(u, fingerprint(a));
  for (const [k, v] of Object.entries(store.docs)) persisted.docs.set(k, fingerprint(v));
  for (const [k, v] of Object.entries(store.meta)) persisted.meta.set(k, fingerprint(v));
}
function diffStore() {
  const next = { accounts: new Map(), docs: new Map(), meta: new Map() };
  const up = { accounts: [], docs: [], meta: [] }, del = { accounts: [], docs: [], meta: [] };
  for (const t of ['accounts', 'docs', 'meta']) {
    for (const [k, v] of Object.entries(store[t])) {
      const f = fingerprint(v);
      next[t].set(k, f);
      if (persisted[t].get(k) !== f) up[t].push([k, v]);
    }
    for (const k of persisted[t].keys()) if (!Object.prototype.hasOwnProperty.call(store[t], k)) del[t].push(k);
  }
  return { next, up, del };
}
async function writeAll() {
  const { next, up, del } = diffStore();
  const count = ['accounts', 'docs', 'meta'].reduce((n, t) => n + up[t].length + del[t].length, 0);
  if (!count) return;
  if (pool) {
    const c = await pool.connect();
    try {
      await c.query('BEGIN');
      for (const k of del.accounts) await c.query('DELETE FROM accounts WHERE username=$1', [k]);
      for (const k of del.docs) await c.query('DELETE FROM docs WHERE path=$1', [k]);
      for (const k of del.meta) await c.query('DELETE FROM meta WHERE key=$1', [k]);
      for (const [u, a] of up.accounts) await c.query('INSERT INTO accounts (username,salt,hash,name,owner,admin) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (username) DO UPDATE SET salt=EXCLUDED.salt,hash=EXCLUDED.hash,name=EXCLUDED.name,owner=EXCLUDED.owner,admin=EXCLUDED.admin', [u, a.salt, a.hash, a.name, !!a.owner, !!a.admin]);
      for (const [k, v] of up.docs) await c.query('INSERT INTO docs (path,value) VALUES ($1,$2) ON CONFLICT (path) DO UPDATE SET value=EXCLUDED.value', [k, JSON.stringify(v)]);
      for (const [k, v] of up.meta) await c.query('INSERT INTO meta (key,value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value', [k, v]);
      await c.query('COMMIT');
    } catch (e) { await c.query('ROLLBACK').catch(() => {}); throw e; } finally { c.release(); }
  } else {
    sqlite.exec('BEGIN');
    try {
      const da = sqlite.prepare('DELETE FROM accounts WHERE username=?'), dd = sqlite.prepare('DELETE FROM docs WHERE path=?'), dm = sqlite.prepare('DELETE FROM meta WHERE key=?');
      for (const k of del.accounts) da.run(k);
      for (const k of del.docs) dd.run(k);
      for (const k of del.meta) dm.run(k);
      const ia = sqlite.prepare('INSERT OR REPLACE INTO accounts (username, salt, hash, name, owner, admin) VALUES (?,?,?,?,?,?)');
      for (const [u, a] of up.accounts) ia.run(u, a.salt, a.hash, a.name, a.owner ? 1 : 0, a.admin ? 1 : 0);
      const id = sqlite.prepare('INSERT OR REPLACE INTO docs (path, value) VALUES (?,?)');
      for (const [k, v] of up.docs) id.run(k, JSON.stringify(v));
      const im = sqlite.prepare('INSERT OR REPLACE INTO meta (key, value) VALUES (?,?)');
      for (const [k, v] of up.meta) im.run(k, v);
      sqlite.exec('COMMIT');
    } catch (e) { sqlite.exec('ROLLBACK'); throw e; }
  }
  for (const t of ['accounts', 'docs', 'meta']) persisted[t] = next[t];
}

const hashPw = (pw, salt) => crypto.pbkdf2Sync(pw, salt, 120000, 32, 'sha256').toString('hex');
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const randStr = (n, alpha = ALNUM) => { let o = ''; while (o.length < n) { const b = crypto.randomBytes(1)[0]; if (b < 256 - (256 % alpha.length)) o += alpha[b % alpha.length]; } return o; };
function setAccount(u, pw, name, role) {
  const salt = crypto.randomBytes(16).toString('hex');
  store.accounts[u] = { salt, hash: hashPw(pw, salt), name, owner: role === 'owner', admin: role === 'admin' };
}
const ownerExists = () => Object.values(store.accounts).some(a => a.owner);
let setupCodeHash = null;
function bootstrap() {
if (!ownerExists()) {
  // کد راه‌اندازی از متغیر محیطی خوانده می‌شود؛ فقط هش آن ذخیره می‌شود و هیچ مقداری در لاگ چاپ نمی‌شود
  const code = (process.env.OWNER_SETUP_CODE || '').trim();
  if (code.length >= 16) {
    setupCodeHash = sha(code);
    store.meta.setup_code_hash = setupCodeHash; save();
    console.log('راه‌اندازی مالک فعال است (کد از تنظیمات سرور خوانده شد).');
  } else {
    setupCodeHash = null;
    console.log('راه‌اندازی مالک فعال نیست: متغیر OWNER_SETUP_CODE (حداقل ۱۶ نویسه) تنظیم نشده است.');
  }
} else {
  if (store.meta.setup_code_hash) { delete store.meta.setup_code_hash; save(); }
}
}

const sessions = new Map(); // token -> { u, exp }  (فقط در حافظه‌ی سرور)
const fails = new Map();    // کلید -> { n, until }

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
function lockedOut(key) { const f = fails.get(key); return f && f.until > Date.now(); }
function failed(key) {
  const f = fails.get(key);
  const base = f && !(f.until && f.until <= Date.now()) ? f.n : 0, n = base + 1;
  fails.set(key, { n, until: n >= MAX_FAILS ? Date.now() + LOCK_MS : 0 });
}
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
  if (seg[0] === 'chat' && seg.length === 2) return existing ? user.staff : true;
  if (seg[0] === 'chatreport' && seg.length === 2) return existing ? user.staff : true;
  if (seg[0] === 'chatmute' && seg.length === 2) return !!user.staff;
  return false;
}
const CHAT_MAX = 300, CHAT_COOLDOWN = 2000, CHAT_LIST = 200;
const chatLast = new Map();
/* پیام گفتگوی سراسری: نویسنده و زمان را سرور تعیین می‌کند؛ فیلدهای اضافه دور ریخته می‌شوند */
function chatDoc(user, id, body) {
  const text = typeof body.text === 'string' ? body.text.replace(/\r/g, '').trim() : '';
  if (!text) return { error: 'متن پیام خالی است' };
  if ([...text].length > CHAT_MAX) return { error: 'پیام بیش از ۳۰۰ نویسه است' };
  let replyTo = null;
  if (body.replyTo && typeof body.replyTo === 'object') {
    const r = body.replyTo;
    const rid = String(r.id || '').slice(0, 80);
    if (rid) replyTo = { id: rid, name: String(r.name || '').slice(0, 40), text: String(r.text || '').slice(0, 120) };
  }
  const acc = store.accounts[user.username] || {};
  return { doc: { id, uid: user.username, name: String(acc.name || user.username).slice(0, 40), text, replyTo, at: Date.now() } };
}
/* پروفایل عمومی: فقط فیلدهای مجاز ذخیره می‌شوند؛ مقادیر نامعتبر رد می‌شوند */
const AVATAR_CHOICES = ['', '🦁', '🦅', '🐎', '🌙', '⚔️', '🛡️', '🌊', '🔥', '🏛️', '🌹', '🧭', '🐉'];
const PROFILE_BIO_MAX = 160, PROFILE_NAME_MAX = 40;
function validateProfile(user, username, body, docs) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { status: 400, error: 'اطلاعات پروفایل درست نیست' };
  const out = { uid: username, at: Date.now() };
  const prev = docs['profiles/' + username] || {};
  // بیو
  if (body.bio !== undefined) {
    if (typeof body.bio !== 'string') return { status: 400, error: 'معرفی باید متن باشد' };
    const bio = body.bio.replace(/\r/g, '').trim();
    if ([...bio].length > PROFILE_BIO_MAX) return { status: 400, error: 'معرفی بیش از ۱۶۰ حرف است' };
    if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(bio)) return { status: 400, error: 'معرفی شامل نویسه‌ی غیرمجاز است' };
    out.bio = bio;
  } else out.bio = prev.bio || '';
  // آواتار: فقط یکی از گزینه‌های تعریف‌شده
  if (body.avatar !== undefined) {
    if (typeof body.avatar !== 'string' || !AVATAR_CHOICES.includes(body.avatar)) return { status: 400, error: 'آواتار انتخاب‌شده معتبر نیست' };
    out.avatar = body.avatar;
  } else out.avatar = prev.avatar || '';
  // نام نمایشی
  if (body.name !== undefined) {
    if (typeof body.name !== 'string') return { status: 400, error: 'نام نمایشی باید متن باشد' };
    const name = body.name.trim();
    if ([...name].length < 2 || [...name].length > PROFILE_NAME_MAX) return { status: 400, error: 'نام نمایشی باید بین ۲ تا ۴۰ حرف باشد' };
    out.name = name;
  } else if (prev.name) out.name = prev.name;
  // نام کاربری عمومی: یکتا
  if (body.username !== undefined) {
    if (typeof body.username !== 'string' || !/^[a-z0-9_]{3,16}$/.test(body.username)) return { status: 400, error: 'نام کاربری فقط حروف انگلیسی، عدد و _ با ۳ تا ۱۶ حرف' };
    const taken = Object.entries(docs).some(([k, d]) => k.startsWith('profiles/') && k !== 'profiles/' + username && d && d.username === body.username);
    if (taken) return { status: 409, error: 'این نام کاربری قبلاً گرفته شده' };
    out.username = body.username;
  } else if (prev.username) out.username = prev.username;
  return { doc: out };
}
const seg0 = p => p.split('/')[0];
function listRows(user, p) {
  const prefix = p + '/';
  const rows = Object.keys(store.docs).filter(k => k.startsWith(prefix) && !k.slice(prefix.length).includes('/')).map(k => store.docs[k]);
  if (p === 'feedback' && !(user && user.staff)) return rows.filter(r => user && r.uid === user.username);
  if (p === 'chat') return rows.sort((a, b) => (a.at || 0) - (b.at || 0)).slice(-CHAT_LIST);
  if (p === 'chatreport') return user && user.staff ? rows.sort((a, b) => (a.at || 0) - (b.at || 0)) : [];
  if (p === 'chatmute') return user && user.staff ? rows : [];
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
// نام نمایشی: ۲ تا ۲۰ کاراکتر (فارسی یا انگلیسی)، عدد، فاصله و _ ؛ فاصله‌های اضافی حذف می‌شوند
const cleanName = v => String(v || '').replace(/\s+/g, ' ').trim();
const nameChangedAt = new Map();
const NAME_RE = /^[\p{L}\p{N}\u200c _]{2,20}$/u;
const nameError = n => NAME_RE.test(n) ? null : 'نام نمایشی باید ۲ تا ۲۰ کاراکتر باشد و فقط شامل حروف فارسی یا انگلیسی، عدد، فاصله و _ باشد';
const publicAcc = (u) => { const a = store.accounts[u]; return { username: u, name: a.name, owner: !!a.owner, admin: !!a.admin }; };
const ipOf = req => (req.socket && req.socket.remoteAddress) || 'x';

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.searchParams.get('path');
  if (req.method === 'OPTIONS') return send(res, 204);
  try {
    if (url.pathname === '/api/health') return send(res, 200, { ok: true });
    if (url.pathname === '/api/owner-status') return send(res, 200, { ownerExists: ownerExists(), setupOpen: !ownerExists() && !!setupCodeHash });

    // راه‌اندازی مالک: فقط وقتی مالکی وجود ندارد و کد درست داده شود؛ اعتبارنامه فقط یک بار برگردانده می‌شود
    if (url.pathname === '/api/setup' && req.method === 'POST') {
      if (ownerExists() || !setupCodeHash) return send(res, 409, { error: 'مالک قبلاً ساخته شده و راه‌اندازی بسته است' });
      const key = 'setup:' + ipOf(req);
      if (lockedOut(key)) return send(res, 429, { error: 'چند بار کد اشتباه وارد شد؛ ۱۵ دقیقه بعد دوباره امتحان کن' });
      const b = await readBody(req);
      if (sha(String(b.code || '').trim()) !== setupCodeHash) { failed(key); return send(res, 403, { error: 'کد راه‌اندازی درست نیست' }); }
      const username = 'mgr_' + randStr(6), password = randStr(20);
      setAccount(username, password, 'مدیر', 'owner'); await save();
      setupCodeHash = null; delete store.meta.setup_code_hash;
      return send(res, 200, { username, password, note: 'این اطلاعات فقط یک بار نشان داده می‌شود. آن را ذخیره کن.' });
    }

    if (url.pathname === '/api/register' && req.method === 'POST') {
      const b = await readBody(req);
      const u = clean(b.username), pw = String(b.password || ''), name = cleanName(b.name);
      if (!/^[a-z0-9_]{3,16}$/.test(u)) return send(res, 400, { error: 'نام کاربری فقط حروف انگلیسی، عدد و _ با ۳ تا ۱۶ حرف' });
      if (pw.length < 6) return send(res, 400, { error: 'رمز حداقل ۶ حرف باشد' });
      if (nameError(name)) return send(res, 400, { error: nameError(name) });
      if (store.accounts[u]) return send(res, 409, { error: 'این نام کاربری گرفته شده' });
      setAccount(u, pw, name, 'player'); store.docs['profiles/' + u] = { uid: u, name, username: u, at: Date.now() }; await save();
      return send(res, 200, { token: newSession(u), ...publicAcc(u) });
    }

    if (url.pathname === '/api/login' && req.method === 'POST') {
      const b = await readBody(req);
      const u = clean(b.username), acc = store.accounts[u];
      if (lockedOut('login:' + u)) return send(res, 429, { error: 'چند بار رمز اشتباه وارد شد؛ ۱۵ دقیقه بعد دوباره امتحان کن' });
      if (!acc) return send(res, 404, { error: 'این حساب وجود ندارد' });
      if (hashPw(String(b.password || ''), acc.salt) !== acc.hash) { failed('login:' + u); return send(res, 401, { error: 'نام کاربری یا رمز اشتباه است' }); }
      fails.delete('login:' + u);
      return send(res, 200, { token: newSession(u), ...publicAcc(u) });
    }

    if (url.pathname === '/api/me') {
      const user = userOf(req); if (!user) return send(res, 401, { error: 'وارد نشده‌ای' });
      return send(res, 200, publicAcc(user.username));
    }
    // تغییر نام نمایشی: فقط نام نمایشی عوض می‌شود؛ نام کاربری، رمز، نقش و داده‌ها دست نمی‌خورند
    if (url.pathname === '/api/me/name' && req.method === 'POST') {
      const user = userOf(req); if (!user) return send(res, 401, { error: 'اول وارد شو' });
      const now = Date.now(), last = nameChangedAt.get(user.username) || 0;
      if (now - last < 3000) return send(res, 429, { error: 'چند ثانیه صبر کن و دوباره بفرست' });
      const b = await readBody(req);
      const name = cleanName(b.name);
      const err = nameError(name); if (err) return send(res, 400, { error: err });
      const acc = store.accounts[user.username];
      if (!acc) return send(res, 404, { error: 'این حساب وجود ندارد' });
      nameChangedAt.set(user.username, now);
      if (acc.name !== name) { acc.name = name; await save(); }
      return send(res, 200, publicAcc(user.username));
    }
    if (url.pathname === '/api/logout' && req.method === 'POST') {
      sessions.delete((req.headers.authorization || '').replace(/^Bearer /, ''));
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
        const u = clean(b.username), pw = String(b.password || ''), name = cleanName(b.name);
        if (!/^[a-z0-9_]{3,16}$/.test(u)) return send(res, 400, { error: 'نام کاربری فقط حروف انگلیسی، عدد و _ با ۳ تا ۱۶ حرف' });
        if (pw.length < 6) return send(res, 400, { error: 'رمز حداقل ۶ حرف باشد' });
        if (nameError(name)) return send(res, 400, { error: nameError(name) });
        if (store.accounts[u]) return send(res, 409, { error: 'این نام کاربری گرفته شده' });
        setAccount(u, pw, name, 'admin'); await save();
        return send(res, 200, publicAcc(u));
      }
      if (url.pathname === '/api/admin/remove' && req.method === 'POST') {
        const b = await readBody(req);
        const u = clean(b.username), acc = store.accounts[u];
        if (!acc || !acc.admin) return send(res, 404, { error: 'این مدیر پیدا نشد' });
        if (acc.owner) return send(res, 403, { error: 'مالک را نمی‌توان حذف کرد' });
        delete store.accounts[u]; dropSessions(u); await save();
        return send(res, 200, { ok: true });
      }
      return send(res, 404, { error: 'پیدا نشد' });
    }

    // مالک و مدیر فقط از راه‌اندازی یا پنل مدیر ساخته می‌شوند؛ ثبت مالکیت عمومی وجود ندارد
    if (url.pathname === '/api/claim' && req.method === 'POST') {
      return send(res, 409, { error: 'مالکیت فقط از راه‌اندازی اولیه ساخته می‌شود' });
    }

    if (url.pathname === '/api/doc') {
      if (!validPath(p)) return send(res, 400, { error: 'مسیر نامعتبر' });
      const user = userOf(req);
      if (req.method === 'GET') {
        if (!canRead(user, p)) return send(res, 403, { error: 'دسترسی نداری' });
        const got = store.docs[p];
        if (seg0(p) === 'feedback' && got && !(user && (user.staff || got.uid === user.username))) return send(res, 403, { error: 'دسترسی نداری' });
        return send(res, 200, { data: got === undefined ? null : got });
      }
      if (req.method === 'PUT') {
        const seg = p.split('/');
        if (seg[0] === 'chatmute' && seg.length === 2) {
          if (!user || !user.staff) return send(res, 403, { error: 'دسترسی نداری' });
          const body = await readBody(req);
          const target = seg[1];
          if (!store.accounts[target]) return send(res, 404, { error: 'این حساب پیدا نشد' });
          if (store.accounts[target].owner || store.accounts[target].admin) return send(res, 403, { error: 'مالک و مدیران سکوت نمی‌شوند' });
          const mins = Math.min(7 * 24 * 60, Math.max(1, Math.round(Number(body.minutes) || 60)));
          store.docs[p] = { id: target, uid: target, by: user.username, until: Date.now() + mins * 60000, at: Date.now() };
          await save();
          return send(res, 200, { ok: true });
        }
        if (user && seg[0] === 'chatreport' && seg.length === 2 && store.docs[p] !== undefined && !user.staff) return send(res, 409, { error: 'قبلاً این پیام را گزارش داده‌ای' });
        if (!canWrite(user, p, store.docs[p])) return send(res, 403, { error: 'دسترسی نداری' });
        if (seg[0] === 'chatreport' && seg.length === 2 && store.docs[p] === undefined) {
          const body = await readBody(req);
          const mid = String(body.msgId || '').slice(0, 80);
          if (!mid || !store.docs['chat/' + mid]) return send(res, 404, { error: 'پیام پیدا نشد' });
          if (store.docs[p]) return send(res, 409, { error: 'قبلاً این پیام را گزارش داده‌ای' });
          const reason = ['توهین', 'اسپم', 'نامناسب', 'سایر'].includes(body.reason) ? body.reason : 'سایر';
          const doc = { id: seg[1], msgId: mid, uid: user.username, reason, at: Date.now() };
          store.docs[p] = doc; await save();
          return send(res, 200, { ok: true });
        }
        if (seg[0] === 'chat' && seg.length === 2 && store.docs[p] === undefined) {
          const now = Date.now();
          const mute = store.docs['chatmute/' + user.username];
          if (mute && mute.until > now) return send(res, 403, { error: 'گفتگو برای تو موقتاً بسته است تا ' + new Date(mute.until).toLocaleTimeString('fa-IR', { timeZone: 'Asia/Tehran', hour: '2-digit', minute: '2-digit' }) });
          if (now - (chatLast.get(user.username) || 0) < CHAT_COOLDOWN) return send(res, 429, { error: 'کمی صبر کن و دوباره بفرست' });
          const c = chatDoc(user, seg[1], await readBody(req));
          if (c.error) return send(res, 400, { error: c.error });
          chatLast.set(user.username, now);
          store.docs[p] = c.doc; await save();
          return send(res, 200, { ok: true, doc: c.doc });
        }
        if (seg[0] === 'profiles' && seg.length === 2) {
          const v = validateProfile(user, seg[1], await readBody(req), store.docs);
          if (v.error) return send(res, v.status || 400, { error: v.error });
          store.docs[p] = v.doc; await save();
          return send(res, 200, { ok: true });
        }
        const body = await readBody(req);
        if (seg[0] === 'feedback' && seg.length === 2 && store.docs[p] === undefined) {
          // نویسنده و زمان بازخورد را سرور تعیین می‌کند تا کسی به نام دیگری ننویسد
          body.uid = user.username; body.at = Date.now();
        }
        store.docs[p] = body; await save();
        return send(res, 200, { ok: true });
      }
      if (req.method === 'DELETE') {
        if (!canWrite(user, p, store.docs[p] || {})) return send(res, 403, { error: 'دسترسی نداری' });
        delete store.docs[p]; await save();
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
if (require.main === module) {
  openStore().then(() => { snapshotPersisted(); bootstrap(); server.listen(PORT, () => console.log('سرور پرشین فرانت روی پورت ' + PORT + ' اجرا شد')); })
    .catch(e => { console.error('راه‌اندازی پایگاه داده ناموفق بود:', e.message); process.exit(1); });
}
