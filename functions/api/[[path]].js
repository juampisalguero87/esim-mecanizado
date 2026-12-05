// API de ESIM Mecanizado (Cloudflare Pages Functions + D1)
// Rutas: GET /api/estado · POST /api/setup · POST /api/login · GET /api/me
//        GET|PUT /api/data · GET /api/admins · POST /api/admin · POST /api/password
//        POST /api/temporal · POST /api/clave-visitas

const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const randHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
});
const err = (msg, status = 400) => json({ error: msg }, status);
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function pbkdf2(pw, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, key, 256);
  return hex(bits);
}
async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}
const b64 = s => btoa(unescape(encodeURIComponent(s)));
const unb64 = s => decodeURIComponent(escape(atob(s)));
function igual(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }

/* ---------- almacenamiento ---------- */
let listo = false;
async function init(db) {
  if (listo) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)'),
    db.prepare('CREATE TABLE IF NOT EXISTS doc (id INTEGER PRIMARY KEY, rev INTEGER NOT NULL, json TEXT)'),
    db.prepare("INSERT OR IGNORE INTO doc (id, rev, json) VALUES (1, 0, NULL)"),
    db.prepare("INSERT OR IGNORE INTO kv (k, v) VALUES ('secret', ?)").bind(randHex(32)),
  ]);
  listo = true;
}
async function getKV(db, k) { const r = await db.prepare('SELECT v FROM kv WHERE k=?').bind(k).first(); return r ? r.v : null; }
async function setKV(db, k, v) { await db.prepare('INSERT INTO kv (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k, v).run(); }
async function getAuth(db) { const v = await getKV(db, 'auth'); return v ? JSON.parse(v) : { admins: [], visita: null }; }
async function setAuth(db, a) { await setKV(db, 'auth', JSON.stringify(a)); }

/* ---------- sesiones firmadas (12 h) ---------- */
async function firmar(db, payload) {
  const secret = await getKV(db, 'secret');
  const body = b64(JSON.stringify({ ...payload, exp: Date.now() + 12 * 3600 * 1000 }));
  return body + '.' + await hmac(secret, body);
}
async function sesion(db, request) {
  const h = request.headers.get('authorization') || '';
  const tok = h.startsWith('Bearer ') ? h.slice(7) : '';
  const [body, sig] = tok.split('.');
  if (!body || !sig) return null;
  const secret = await getKV(db, 'secret');
  if (!igual(sig, await hmac(secret, body))) return null;
  let p; try { p = JSON.parse(unb64(body)); } catch { return null; }
  if (!p.exp || p.exp < Date.now()) return null;
  if (p.rol === 'admin') {   // el admin tiene que seguir existiendo y no haber cambiado la contraseña desde que entró
    const a = (await getAuth(db)).admins.find(x => x.id === p.id);
    if (!a || a.ver !== p.ver) return null;
    p.nombre = a.nombre;
  }
  if (p.rol === 'visita') {
    const v = (await getAuth(db)).visita;
    if (!v || v.ver !== p.ver) return null;
  }
  return p;
}
const publicoAdmin = a => ({ id: a.id, nombre: a.nombre, email: a.email || '', mustChange: !!a.mustChange });
async function nuevaClave(pw) { const salt = randHex(16); return { salt, hash: await pbkdf2(pw, salt) }; }
const okPw = pw => typeof pw === 'string' && pw.length >= 4 && pw.length <= 200;

export async function onRequest({ request, env, params }) {
  if (!env.DB) return err('Falta configurar la base de datos (binding DB).', 500);
  const db = env.DB;
  await init(db);
  const ruta = (params.path || []).join('/');
  const m = request.method;
  let body = {};
  if (m === 'POST' || m === 'PUT') { try { body = await request.json(); } catch { return err('Pedido inválido'); } }

  try {
    /* --- públicas --- */
    if (ruta === 'estado' && m === 'GET') {
      const a = await getAuth(db);
      return json({ configurado: a.admins.length > 0, admins: a.admins.map(publicoAdmin), visita: !!a.visita });
    }

    if (ruta === 'setup' && m === 'POST') {
      const a = await getAuth(db);
      if (a.admins.length) return err('Los administradores ya fueron creados.', 409);
      const lista = Array.isArray(body.admins) ? body.admins : [];
      if (lista.length !== 2 || lista.some(x => !String(x.nombre || '').trim() || !okPw(x.pw))) return err('Faltan datos de los 2 administradores (contraseña de 4 caracteres o más).');
      if (!okPw(body.claveVisitas)) return err('La clave de visitas debe tener 4 caracteres o más.');
      const admins = [];
      for (const x of lista) admins.push({ id: 'u' + randHex(5), nombre: String(x.nombre).trim().slice(0, 80), email: String(x.email || '').trim().slice(0, 120), ver: 1, ...(await nuevaClave(x.pw)) });
      await setAuth(db, { admins, visita: { ver: 1, ...(await nuevaClave(body.claveVisitas)) } });
      // si se mandan datos iniciales (copia existente), se guardan
      if (body.data && typeof body.data === 'object') await db.prepare('UPDATE doc SET json=?, rev=rev+1 WHERE id=1').bind(JSON.stringify(body.data)).run();
      const u = admins[0];
      return json({ token: await firmar(db, { rol: 'admin', id: u.id, ver: u.ver }), usuario: { ...publicoAdmin(u), rol: 'admin' } });
    }

    if (ruta === 'login' && m === 'POST') {
      const a = await getAuth(db);
      if (body.tipo === 'visita') {
        if (a.visita && okPw(body.clave) && igual(await pbkdf2(body.clave, a.visita.salt), a.visita.hash))
          return json({ token: await firmar(db, { rol: 'visita', ver: a.visita.ver }), usuario: { id: 'visita', nombre: 'Visitas', rol: 'viewer' } });
        await sleep(800); return err('Clave de visitas incorrecta.', 401);
      }
      const u = a.admins.find(x => x.id === body.id);
      if (u && okPw(body.pw) && igual(await pbkdf2(body.pw, u.salt), u.hash))
        return json({ token: await firmar(db, { rol: 'admin', id: u.id, ver: u.ver }), usuario: { ...publicoAdmin(u), rol: 'admin' } });
      await sleep(800); return err('Contraseña incorrecta.', 401);
    }

    /* --- con sesión --- */
    const s = await sesion(db, request);
    if (!s) return err('Sesión vencida o inválida. Volvé a ingresar.', 401);
    const esAdmin = s.rol === 'admin';

    if (ruta === 'me' && m === 'GET') {
      if (!esAdmin) return json({ usuario: { id: 'visita', nombre: 'Visitas', rol: 'viewer' } });
      const u = (await getAuth(db)).admins.find(x => x.id === s.id);
      return json({ usuario: { ...publicoAdmin(u), rol: 'admin' } });
    }

    if (ruta === 'data' && m === 'GET') {
      const r = await db.prepare('SELECT rev, json FROM doc WHERE id=1').first();
      const desde = Number(new URL(request.url).searchParams.get('rev'));
      if (Number.isFinite(desde) && desde === r.rev) return json({ rev: r.rev, igual: true });
      return json({ rev: r.rev, data: r.json ? JSON.parse(r.json) : null });
    }

    if (!esAdmin) return err('Solo los administradores pueden modificar datos.', 403);
    const auth = await getAuth(db);
    const yo = auth.admins.find(x => x.id === s.id);

    if (ruta === 'data' && m === 'PUT') {
      if (yo.mustChange) return err('Primero cambiá tu contraseña temporal.', 403);
      if (!body.data || typeof body.data !== 'object') return err('Datos inválidos');
      const txt = JSON.stringify(body.data);
      if (txt.length > 900000) return err('Los datos superan el tamaño permitido.', 413);
      const r = await db.prepare('UPDATE doc SET json=?, rev=rev+1 WHERE id=1 AND rev=?').bind(txt, Number(body.rev)).run();
      if (!r.meta || r.meta.changes !== 1) {
        const cur = await db.prepare('SELECT rev, json FROM doc WHERE id=1').first();
        return json({ error: 'conflicto', rev: cur.rev, data: cur.json ? JSON.parse(cur.json) : null }, 409);
      }
      return json({ rev: Number(body.rev) + 1 });
    }

    if (ruta === 'admins' && m === 'GET') return json({ admins: auth.admins.map(publicoAdmin) });

    if (ruta === 'admin' && m === 'POST') {
      const u = auth.admins.find(x => x.id === body.id); if (!u) return err('Administrador inexistente', 404);
      if (body.nombre !== undefined) { const n = String(body.nombre).trim(); if (!n) return err('El nombre no puede quedar vacío'); u.nombre = n.slice(0, 80); }
      if (body.email !== undefined) u.email = String(body.email).trim().slice(0, 120);
      await setAuth(db, auth); return json({ ok: true, admins: auth.admins.map(publicoAdmin) });
    }

    if (ruta === 'password' && m === 'POST') {
      const id = body.id || s.id, u = auth.admins.find(x => x.id === id);
      if (!u) return err('Administrador inexistente', 404);
      if (yo.mustChange && id !== yo.id) return err('Primero cambiá tu contraseña temporal.', 403);
      if (!okPw(body.nuevo)) return err('La contraseña debe tener al menos 4 caracteres.');
      Object.assign(u, await nuevaClave(body.nuevo)); u.ver = (u.ver || 1) + 1; delete u.mustChange;
      await setAuth(db, auth);
      const resp = { ok: true };
      if (id === s.id) resp.token = await firmar(db, { rol: 'admin', id: u.id, ver: u.ver }); // sigue logueado con la nueva
      return json(resp);
    }

    if (ruta === 'temporal' && m === 'POST') {
      if (yo.mustChange) return err('Primero cambiá tu contraseña temporal.', 403);
      const u = auth.admins.find(x => x.id === body.id); if (!u) return err('Administrador inexistente', 404);
      const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
      const tmp = [...crypto.getRandomValues(new Uint8Array(10))].map(x => abc[x % abc.length]).join('');
      Object.assign(u, await nuevaClave(tmp)); u.ver = (u.ver || 1) + 1; u.mustChange = true;
      await setAuth(db, auth);
      return json({ ok: true, temporal: tmp, email: u.email, nombre: u.nombre });
    }

    if (ruta === 'clave-visitas' && m === 'POST') {
      if (!okPw(body.clave)) return err('La clave de visitas debe tener al menos 4 caracteres.');
      auth.visita = { ver: ((auth.visita && auth.visita.ver) || 1) + 1, ...(await nuevaClave(body.clave)) };
      await setAuth(db, auth); return json({ ok: true });
    }

    return err('Ruta inexistente', 404);
  } catch (e) {
    return err('Error del servidor: ' + (e && e.message || e), 500);
  }
}
