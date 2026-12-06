'use strict';
// Beat Onion server. No dependencies, needs Node 18+. Run: node server.js
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = +process.env.PORT || 3000;
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const UP_DIR = path.join(DATA_DIR, 'uploads');
const ADMINS = (process.env.ADMIN_USERS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const SESSION_MS = 30 * 24 * 3600 * 1000;
fs.mkdirSync(UP_DIR, { recursive: true });

// ---------- storage: one JSON file, written atomically ----------
const DB_FILE = path.join(DATA_DIR, 'data.json');
let db = { users: {}, sessions: {}, producers: {}, requests: {}, messages: {} };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DB_FILE, 'utf8'))); } catch (e) {}
let dirty = false, timer = null;
function save() { dirty = true; if (!timer) timer = setTimeout(flush, 250); }
function flush() {
  timer = null; if (!dirty) return; dirty = false;
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db)); fs.renameSync(tmp, DB_FILE);
}
['SIGTERM', 'SIGINT'].forEach(s => process.on(s, () => { flush(); process.exit(0); }));
setInterval(() => {
  const now = Date.now(); let ch = false;
  for (const k of Object.keys(db.sessions)) if (db.sessions[k].exp < now) { delete db.sessions[k]; ch = true; }
  if (ch) save();
}, 3600 * 1000).unref();

// ---------- helpers ----------
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const ID_RE = /^u[a-f0-9]{16}$/;
const UPLOAD_RE = /^\/uploads\/[a-f0-9]{32}\.(mp3|wav|m4a|jpg|png|webp)$/;
const MIME = { mp3: 'audio/mpeg', wav: 'audio/wav', m4a: 'audio/mp4', jpg: 'image/jpeg', png: 'image/png', webp: 'image/webp' };

function ip(req) {
  if (TRUST_PROXY) { const f = req.headers['x-forwarded-for']; if (f) return String(f).split(',')[0].trim(); }
  return req.socket.remoteAddress || '?';
}
function baseHeaders(extra) {
  return Object.assign({
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY',
  }, extra || {});
}
function send(res, status, obj, extra) {
  const body = JSON.stringify(obj);
  res.writeHead(status, baseHeaders(Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, extra)));
  res.end(body);
}
function fail(res, status, msg) { send(res, status, { error: msg }); }
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > limit) { reject(Object.assign(new Error('too large'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
async function readJson(req, limit) {
  const b = await readBody(req, limit || 300 * 1024);
  try { const j = JSON.parse(b.toString('utf8')); if (j && typeof j === 'object' && !Array.isArray(j)) return j; } catch (e) {}
  throw Object.assign(new Error('bad json'), { status: 400 });
}
function cookies(req) {
  const o = {}; String(req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); });
  return o;
}
function session(req) {
  const t = cookies(req).bo_sid; if (!t) return null;
  const s = db.sessions[sha(t)]; if (!s || s.exp < Date.now()) return null;
  const u = db.users[s.uid]; if (!u) return null;
  return { uid: s.uid, username: u.username, admin: ADMINS.includes(u.username) };
}
function cookieHeader(req, token, maxAge) {
  const secure = req.headers['x-forwarded-proto'] === 'https' || process.env.COOKIE_SECURE === '1';
  return `bo_sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}` + (secure ? '; Secure' : '');
}
function startSession(req, res, uid) {
  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[sha(token)] = { uid, exp: Date.now() + SESSION_MS }; save();
  return cookieHeader(req, token, Math.floor(SESSION_MS / 1000));
}
function hashPw(pw, salt) {
  return new Promise((ok, no) => crypto.scrypt(pw, salt, 64, { N: 16384, r: 8, p: 1 }, (e, k) => e ? no(e) : ok(k)));
}
// simple in-memory rate limiter: allow `max` hits per `win` ms per key
const hits = new Map();
function limited(key, max, win) {
  const now = Date.now(); const h = (hits.get(key) || []).filter(t => now - t < win);
  if (h.length >= max) { hits.set(key, h); return true; }
  h.push(now); hits.set(key, h); return false;
}
function failed(key) { const now = Date.now(); const h = (hits.get('f:' + key) || []).filter(t => now - t < 15 * 60e3); h.push(now); hits.set('f:' + key, h); }
function tooManyFails(key) { const now = Date.now(); return (hits.get('f:' + key) || []).filter(t => now - t < 15 * 60e3).length >= 8; }
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (!v.some(t => now - t < 3600e3)) hits.delete(k); }, 600e3).unref();

const str = (v, max) => typeof v === 'string' && v.length <= max;

// ---------- validation of what users may store ----------
function cleanProducer(d) {
  if (!str(d.name, 40) || !d.name.trim()) return null;
  const out = { name: d.name.trim(), role: str(d.role, 20) ? d.role : 'Producer', bio: str(d.bio, 240) ? d.bio : '',
    btc: str(d.btc, 90) ? d.btc : '', cash: str(d.cash, 21) ? d.cash : '', ts: Number(d.ts) || Date.now(),
    cover: '', beats: [], saved: [], reads: {}, lastRead: Number(d.lastRead) || 0 };
  if (d.cover) { if (!UPLOAD_RE.test(d.cover)) return null; out.cover = d.cover; }
  if (!Array.isArray(d.beats) || d.beats.length > 300) return null;
  for (const b of d.beats) {
    if (!b || typeof b !== 'object' || !str(b.id, 40) || !str(b.title, 80)) return null;
    if (b.audio && !UPLOAD_RE.test(b.audio)) return null;
    out.beats.push({
      id: b.id, title: b.title, genre: str(b.genre, 30) ? b.genre : '', key: str(b.key, 12) ? b.key : '', mood: str(b.mood, 30) ? b.mood : '',
      human: !!b.human, bpm: Math.max(0, Math.min(999, Number(b.bpm) || 0)), price: Math.max(0, Math.min(1e6, Number(b.price) || 0)),
      lic: ['MP3 lease', 'WAV lease', 'Stems', 'Exclusive'].includes(b.lic) ? b.lic : 'MP3 lease',
      pay: '', sold: !!b.sold, ts: Number(b.ts) || Date.now(), audio: b.audio || '',
    });
  }
  if (Array.isArray(d.saved)) out.saved = d.saved.filter(x => str(x, 40)).slice(0, 500);
  if (d.reads && typeof d.reads === 'object') for (const k of Object.keys(d.reads).slice(0, 500)) if (str(k, 80) && Number.isFinite(d.reads[k])) out.reads[k] = d.reads[k];
  return out;
}
function cleanRequests(d) {
  if (!Array.isArray(d.items) || d.items.length > 50) return null;
  const items = [];
  for (const r of d.items) {
    if (!r || !str(r.id, 40) || !str(r.title, 80) || !r.title.trim()) return null;
    items.push({ id: r.id, title: r.title, genre: str(r.genre, 30) ? r.genre : '', bpm: Number(r.bpm) || 0,
      budget: Math.max(0, Number(r.budget) || 0), desc: str(r.desc, 300) ? r.desc : '', ts: Number(r.ts) || Date.now() });
  }
  return { items };
}
function cleanMessages(d) {
  if (!Array.isArray(d.out) || d.out.length > 200) return null;
  const out = [];
  for (const m of d.out) {
    if (!m || !str(m.id, 40) || !ID_RE.test(m.to || '') || !db.users[m.to] || !str(m.text, 500) || !m.text.trim()) return null;
    const o = { id: m.id, to: m.to, text: m.text, ts: Number(m.ts) || Date.now() };
    if (str(m.bid, 40) && m.bid) { o.bid = m.bid; o.bt = str(m.bt, 80) ? m.bt : ''; }
    out.push(o);
  }
  return { out };
}

// ---------- uploads ----------
function sniff(b) {
  if (b.length < 12) return null;
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return ['jpg', 'image'];
  if (b[0] === 0x89 && b.toString('latin1', 1, 4) === 'PNG') return ['png', 'image'];
  if (b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP') return ['webp', 'image'];
  if (b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WAVE') return ['wav', 'audio'];
  if (b.toString('latin1', 4, 8) === 'ftyp') return ['m4a', 'audio'];
  if (b.toString('latin1', 0, 3) === 'ID3' || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0)) return ['mp3', 'audio'];
  return null;
}
function serveUpload(req, res, name) {
  if (!/^[a-f0-9]{32}\.(mp3|wav|m4a|jpg|png|webp)$/.test(name)) return fail(res, 404, 'not found');
  const f = path.join(UP_DIR, name);
  fs.stat(f, (e, st) => {
    if (e || !st.isFile()) return fail(res, 404, 'not found');
    const h = baseHeaders({ 'Content-Type': MIME[name.split('.')[1]], 'Accept-Ranges': 'bytes', 'Cache-Control': 'public, max-age=31536000, immutable' });
    const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
    if (m && (m[1] || m[2])) {
      let a = m[1] ? +m[1] : Math.max(0, st.size - +m[2]), z = m[1] && m[2] ? +m[2] : st.size - 1;
      if (a > z || a >= st.size) { res.writeHead(416, Object.assign(h, { 'Content-Range': 'bytes */' + st.size })); return res.end(); }
      z = Math.min(z, st.size - 1);
      res.writeHead(206, Object.assign(h, { 'Content-Range': `bytes ${a}-${z}/${st.size}`, 'Content-Length': z - a + 1 }));
      return fs.createReadStream(f, { start: a, end: z }).pipe(res);
    }
    res.writeHead(200, Object.assign(h, { 'Content-Length': st.size }));
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(f).pipe(res);
  });
}

// ---------- routes ----------
const INDEX = fs.existsSync(path.join(__dirname, 'index.html')) ? path.join(__dirname, 'index.html') : path.join(__dirname, 'public', 'index.html');
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

async function handle(req, res) {
  const url = new URL(req.url, 'http://x'); const p = url.pathname;
  if ((req.method === 'GET' || req.method === 'HEAD') && (p === '/' || p === '/index.html')) {
    return fs.readFile(INDEX, (e, b) => {
      if (e) return fail(res, 500, 'missing public/index.html');
      res.writeHead(200, baseHeaders({ 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': CSP, 'Cache-Control': 'no-cache' }));
      res.end(req.method === 'HEAD' ? undefined : b);
    });
  }
  if ((req.method === 'GET' || req.method === 'HEAD') && p.startsWith('/uploads/')) return serveUpload(req, res, p.slice(9));
  if (!p.startsWith('/api/')) return fail(res, 404, 'not found');

  // state-changing calls must carry a custom header, which browsers only allow from our own page
  if (req.method !== 'GET' && req.headers['x-bo'] !== '1') return fail(res, 403, 'forbidden');

  if (p === '/api/me' && req.method === 'GET') {
    const s = session(req); return send(res, 200, s ? { id: s.uid, username: s.username, admin: s.admin } : {});
  }

  if (p === '/api/signup' && req.method === 'POST') {
    if (limited('su:' + ip(req), 10, 3600e3)) return fail(res, 429, 'Too many sign-ups from this network. Try again later.');
    const d = await readJson(req, 4096);
    const name = String(d.username || '').trim().toLowerCase(), pw = String(d.password || '');
    if (!/^[a-z0-9_]{3,20}$/.test(name)) return fail(res, 400, 'Username: 3-20 letters, numbers or underscores.');
    if (pw.length < 6 || pw.length > 200) return fail(res, 400, 'Password needs at least 6 characters.');
    if (Object.values(db.users).some(u => u.username === name)) return fail(res, 409, 'That username is taken.');
    const id = 'u' + crypto.randomBytes(8).toString('hex'), salt = crypto.randomBytes(16);
    const hash = await hashPw(pw, salt);
    if (Object.values(db.users).some(u => u.username === name)) return fail(res, 409, 'That username is taken.');
    db.users[id] = { username: name, salt: salt.toString('hex'), hash: hash.toString('hex'), ts: Date.now(), bytes: 0 };
    const c = startSession(req, res, id);
    return send(res, 200, { id, username: name, admin: ADMINS.includes(name) }, { 'Set-Cookie': c });
  }

  if (p === '/api/login' && req.method === 'POST') {
    const d = await readJson(req, 4096);
    const name = String(d.username || '').trim().toLowerCase(), pw = String(d.password || '');
    const key = ip(req) + ':' + name;
    if (tooManyFails(key)) return fail(res, 429, 'Too many wrong attempts. Try again in 15 minutes.');
    const id = Object.keys(db.users).find(k => db.users[k].username === name);
    const u = id && db.users[id];
    const h = await hashPw(pw.slice(0, 200), u ? Buffer.from(u.salt, 'hex') : Buffer.alloc(16));
    if (!u || !crypto.timingSafeEqual(h, Buffer.from(u.hash, 'hex'))) { failed(key); return fail(res, 401, 'Wrong username or password.'); }
    const c = startSession(req, res, id);
    return send(res, 200, { id, username: name, admin: ADMINS.includes(name) }, { 'Set-Cookie': c });
  }

  if (p === '/api/logout' && req.method === 'POST') {
    const t = cookies(req).bo_sid; if (t) { delete db.sessions[sha(t)]; save(); }
    return send(res, 200, {}, { 'Set-Cookie': cookieHeader(req, '', 0) });
  }

  if (p === '/api/data' && req.method === 'GET') {
    const me = session(req);
    const producers = {};
    for (const k of Object.keys(db.producers)) {
      const d = db.producers[k];
      producers[k] = (me && me.uid === k) ? d : Object.assign({}, d, { saved: [], reads: {}, lastRead: 0 });
    }
    const messages = {};
    if (me) for (const k of Object.keys(db.messages)) {
      const o = db.messages[k].out || [];
      const list = k === me.uid ? o : o.filter(m => m.to === me.uid);
      if (list.length) messages[k] = { out: list };
    }
    return send(res, 200, { producers, requests: db.requests, messages });
  }

  let m;
  if ((m = /^\/api\/doc\/(producers|requests|messages)\/([^/]+)$/.exec(p)) && req.method === 'PUT') {
    const me = session(req); if (!me) return fail(res, 401, 'Log in first.');
    const c = m[1], id = m[2];
    if (!ID_RE.test(id) || !db.users[id]) return fail(res, 400, 'bad id');
    if (id !== me.uid && !(me.admin && c !== 'messages')) return fail(res, 403, 'You can only change your own data.');
    if (limited('w:' + me.uid, 120, 60e3)) return fail(res, 429, 'Slow down a little.');
    const d = await readJson(req);
    const clean = c === 'producers' ? cleanProducer(d) : c === 'requests' ? cleanRequests(d) : cleanMessages(d);
    if (!clean) return fail(res, 400, 'That data isn’t valid.');
    if (c === 'producers' && id !== me.uid && !db.producers[id]) return fail(res, 400, 'No such profile.');
    db[c][id] = clean; save();
    return send(res, 200, { ok: true });
  }

  if (p === '/api/upload' && req.method === 'POST') {
    const me = session(req); if (!me) return fail(res, 401, 'Log in first.');
    if (limited('up:' + me.uid, 30, 3600e3)) return fail(res, 429, 'Too many uploads. Try again later.');
    const b = await readBody(req, 25 * 1024 * 1024);
    const kind = sniff(b);
    if (!kind) return fail(res, 400, 'Upload an MP3, WAV or M4A file (or a JPG, PNG or WebP image).');
    if (kind[1] === 'image' && b.length > 5 * 1024 * 1024) return fail(res, 413, 'Images must be under 5 MB.');
    const u = db.users[me.uid];
    if ((u.bytes || 0) + b.length > 1024 * 1024 * 1024) return fail(res, 413, 'Storage limit reached.');
    const name = crypto.randomBytes(16).toString('hex') + '.' + kind[0];
    await fs.promises.writeFile(path.join(UP_DIR, name), b);
    u.bytes = (u.bytes || 0) + b.length; save();
    return send(res, 200, { id: name, url: '/uploads/' + name, sizeBytes: b.length });
  }

  return fail(res, 404, 'not found');
}

http.createServer((req, res) => {
  handle(req, res).catch(e => {
    if (res.headersSent) return res.destroy();
    fail(res, e.status || 500, e.status ? e.message : 'Server error');
    if (!e.status) console.error(e);
  });
}).listen(PORT, () => console.log('Beat Onion running on http://localhost:' + PORT + '  (data: ' + DATA_DIR + ')'));
