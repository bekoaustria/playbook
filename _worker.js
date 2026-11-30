/* Beko Austria Playbook – Cloudflare Pages (Advanced Mode) · Portal, Zugänge, Verzeichnis, Datendrehscheibe
   /                → Portal (Cockpit, Zugänge, Verzeichnis, Daten & Schnittstellen)
   /strategie/      → Strategic Tasks & Projektpläne
   Bindings: KV PLAYBOOK, KV STRATEGIE, optional KV KALENDER (Aktionskalender), optional D1 ADAPP_DB (AD-App, nur lesend)
   Variablen: ACCESS_TEAM, ACCESS_AUD, ADMIN_EMAILS, ADMIN_PASSWORD, VIEW_PASSWORD, AK_URL, AK_PASSWORD, HUB_KEY,
              CF_API_TOKEN, CF_ACCOUNT_ID, ACCESS_GROUPS (JSON {"adapp":"<Access-Gruppen-ID>", …}) */
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
const enc = new TextEncoder(), dec = new TextDecoder();
async function same(a, b){ if (!a || !b) return false; const [x, y] = await Promise.all([crypto.subtle.digest('SHA-256', enc.encode(a)), crypto.subtle.digest('SHA-256', enc.encode(b))]); const u = new Uint8Array(x), v = new Uint8Array(y); let d = 0; for (let i = 0; i < u.length; i++) d |= u[i] ^ v[i]; return d === 0; }
const b64u = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const slow = () => new Promise(r => setTimeout(r, 400));
const lc = s => String(s || '').trim().toLowerCase();
const list = s => String(s || '').split(/[,;\s]+/).map(lc).filter(Boolean);

/* ---------- Rollen ---------- */
const APPS = ['aktionen','strategie','cp','adapp','inc','incmm','incep','budget','daten'];
const E = 'edit', V = 'view', N = 'none';
const ROLES = {
  admin:{ n:'Admin', admin:true, a:{ aktionen:E, strategie:E, cp:E, adapp:E, inc:E, incmm:E, incep:E, budget:E, daten:E } },
  sd:{ n:'Sales Director', admin:true, a:{ aktionen:E, strategie:E, cp:E, adapp:E, inc:E, incmm:E, incep:E, budget:E, daten:E } },
  gf:{ n:'Geschäftsführung', a:{ aktionen:V, strategie:V, cp:V, adapp:V, inc:V, incmm:V, incep:V, budget:V, daten:V } },
  kam:{ n:'Key Account', a:{ aktionen:E, strategie:E, cp:V, adapp:V, inc:E, incmm:E, incep:E, budget:V, daten:V } },
  ad:{ n:'Außendienst', a:{ aktionen:V, strategie:V, cp:N, adapp:E, inc:V, incmm:V, incep:V, budget:N, daten:N } },
  id:{ n:'Innendienst', a:{ aktionen:E, strategie:V, cp:N, adapp:V, inc:V, incmm:V, incep:V, budget:N, daten:V } },
  mkt:{ n:'Marketing', a:{ aktionen:E, strategie:E, cp:V, adapp:N, inc:E, incmm:E, incep:E, budget:N, daten:V } },
  pm:{ n:'Produktmanagement', a:{ aktionen:E, strategie:E, cp:V, adapp:N, inc:V, incmm:V, incep:V, budget:N, daten:V } },
  sc:{ n:'Supply Chain', a:{ aktionen:V, strategie:E, cp:N, adapp:N, inc:N, incmm:N, incep:N, budget:N, daten:E } },
  fin:{ n:'Finance', a:{ aktionen:V, strategie:V, cp:V, adapp:V, inc:V, incmm:V, incep:V, budget:E, daten:V } },
  lesen:{ n:'Nur lesen', a:{ aktionen:V, strategie:V, cp:V, adapp:N, inc:N, incmm:N, incep:N, budget:N, daten:N } } };
function perms(u){ const r = ROLES[u && u.role] || ROLES.lesen, o = (u && u.apps) || {}, out = {}; APPS.forEach(k => { out[k] = [E, V, N].includes(o[k]) ? o[k] : r.a[k] || N; }); return out; }

/* ---------- Anmeldung: Cloudflare Access (JWT geprüft) oder Passwort ---------- */
let CERTS = null, CERTS_AT = 0;
async function accessUser(req, env){
  if (!env.ACCESS_TEAM || !env.ACCESS_AUD) return null;
  const ck = (req.headers.get('cookie') || '').match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  const tok = req.headers.get('cf-access-jwt-assertion') || (ck && ck[1]); if (!tok) return null;
  try {
    const [h, p, sg] = tok.split('.'); const hd = JSON.parse(dec.decode(b64u(h))), pl = JSON.parse(dec.decode(b64u(p)));
    const aud = Array.isArray(pl.aud) ? pl.aud : [pl.aud]; if (!list(env.ACCESS_AUD).some(a => aud.map(lc).includes(a)) || !pl.exp || pl.exp * 1000 < Date.now()) return null;
    if (!CERTS || Date.now() - CERTS_AT > 3600e3){ const r = await fetch('https://' + env.ACCESS_TEAM + '.cloudflareaccess.com/cdn-cgi/access/certs'); CERTS = (await r.json()).keys || []; CERTS_AT = Date.now(); }
    const jwk = CERTS.find(k => k.kid === hd.kid); if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name:'RSASSA-PKCS1-v1_5', hash:'SHA-256' }, false, ['verify']);
    return (await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64u(sg), enc.encode(h + '.' + p))) ? lc(pl.email || pl.sub) : null;
  } catch(e){ return null; }
}
const kvj = async (ns, k, d) => { if (!ns) return d; try { const v = await ns.get(k, 'json'); return v == null ? d : v; } catch(e){ return d; } };
async function who(req, env){
  const users = await kvj(env.PLAYBOOK, 'users', {});
  const email = await accessUser(req, env);
  if (email){
    const u = users[email], boot = list(env.ADMIN_EMAILS).includes(email);
    if (boot) return { email, name: (u && u.name) || email, role:'admin', admin:true, perms: perms({ role:'admin' }) };
    if (!u || u.active === false) return { email, name: email, role:'', admin:false, perms: perms({ role:'x', apps: Object.fromEntries(APPS.map(a => [a, N])) }), unknown: !u };
    return { email, name: u.name || email, role: u.role, admin: !!(ROLES[u.role] || {}).admin, perms: perms(u) };
  }
  const h = req.headers.get('authorization') || '', pw = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (await same(pw, env.ADMIN_PASSWORD)) return { email:'', name:'Admin', role:'admin', admin:true, perms: perms({ role:'admin' }) };
  if (env.VIEW_PASSWORD && await same(pw, env.VIEW_PASSWORD)) return { email:'', name:'Lesen', role:'gf', admin:false, perms: perms({ role:'gf' }) };
  return null;
}
const sso = env => !!(env.ACCESS_TEAM && env.ACCESS_AUD);

/* ---------- Datum, Feiertage, Forecast-Regel ---------- */
const pad = n => String(n).padStart(2, '0'), iso = (y, m, d) => y + '-' + pad(m) + '-' + pad(d);
const toU = s => Date.UTC(+s.slice(0,4), +s.slice(5,7) - 1, +s.slice(8,10)), fromU = t => { const d = new Date(t); return iso(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate()); };
const addDays = (s, n) => fromU(toU(s) + n * 864e5), dow = s => new Date(s + 'T12:00:00Z').getUTCDay();
const isIso = s => /^\d{4}-\d\d-\d\d$/.test(String(s || ''));
function today(){ const p = {}; new Intl.DateTimeFormat('en-CA', { timeZone:'Europe/Vienna', year:'numeric', month:'2-digit', day:'2-digit' }).formatToParts(new Date()).forEach(x => p[x.type] = x.value); return p.year + '-' + p.month + '-' + p.day; }
function fcMeeting(y, m){ while (m < 1){ m += 12; y--; } const wd = new Date(Date.UTC(y, m - 1, 1)).getUTCDay(); return iso(y, m, 1 + ((2 - wd + 7) % 7) + 7); }
function fcDate(need, lt){ if (!isIso(need)) return ''; const y = +need.slice(0,4), m = +need.slice(5,7), l = addDays(need, -(lt || 8) * 7); let k = 2, d = fcMeeting(y, m - k); while (d > l && k < 6){ k++; d = fcMeeting(y, m - k); } return d; }
function easter(y){ const a=y%19,b=Math.floor(y/100),c=y%100,d=Math.floor(b/4),e=b%4,f=Math.floor((b+8)/25),g=Math.floor((b-f+1)/3),h=(19*a+b-d-g+15)%30,i=Math.floor(c/4),k=c%4,l=(32+2*e+2*i-h-k)%7,m=Math.floor((a+11*h+22*l)/451),mo=Math.floor((h+l-7*m+114)/31),da=((h+l-7*m+114)%31)+1; return iso(y,mo,da); }
const HOL = {}; function hol(y){ if (HOL[y]) return HOL[y]; const e = easter(y); return HOL[y] = new Set(['01-01','01-06','05-01','08-15','10-26','11-01','12-08','12-25','12-26'].map(x => y + '-' + x).concat([1, 39, 50, 60].map(n => addDays(e, n)))); }
const isWd = d => dow(d) % 6 !== 0 && !hol(+d.slice(0,4)).has(d);
function firstWd(d){ let x = d.slice(0,8) + '01'; while (!isWd(x)) x = addDays(x, 1); return x; }
function addWd(d, n){ while (n > 0){ d = addDays(d, 1); if (isWd(d)) n--; } return d; }
const DOTM_RE = /deal\s*of\s*the\s*month|\bdotm\b/i;
function akClDate(c, it){ const d = +it.days || 0; if (it.when === 'ms') return addWd(firstWd(c.start), d); if (it.when === 'fc'){ const f = fcDate(c.start, 8); return addDays(f || c.start, -d); } if (it.when === 'after') return addDays(addDays(c.start, (c.count || 1) - 1), d); return addDays(c.start, -d); }

/* ---------- Verzeichnis: Personen (aus den Zugängen) + Gruppen/Abteilungen ---------- */
function directory(users, groups){
  const dir = {};
  Object.entries(users || {}).forEach(([em, u]) => { if (u.active === false) return; if (u.name) dir[u.name] = [em]; String(u.dept || '').split(/\s*\/\s*/).filter(Boolean).forEach(g => { (dir[g] = dir[g] || []).push(em); }); });
  Object.entries(groups || {}).forEach(([g, x]) => { dir[g] = [...new Set((dir[g] || []).concat(list((x && x.emails) || '')))]; });
  Object.keys(dir).forEach(k => { dir[k] = [...new Set(dir[k])]; if (!dir[k].length) delete dir[k]; });
  return dir;
}

/* ---------- Aktionskalender: über seine API (bevorzugt) oder direkt im KV ---------- */
function akApi(env){ return env.AK_URL && env.AK_PASSWORD ? env.AK_URL.replace(/\/+$/, '') : ''; }
async function akFetch(env, path, opt){ const r = await fetch(akApi(env) + path, Object.assign({ cf:{ cacheTtl: 0 } }, opt || {}, { headers: Object.assign({ 'content-type':'application/json', authorization:'Bearer ' + env.AK_PASSWORD }, (opt && opt.headers) || {}) })); if (r.status === 401 || r.status === 403) throw new Error('Aktionskalender: Anmeldung abgelehnt (AK_PASSWORD prüfen)'); if (!r.ok) throw new Error('Aktionskalender: HTTP ' + r.status); return r.json(); }
async function akGetConfig(env){ if (akApi(env)){ const j = await akFetch(env, '/api/config'); return j.config || null; } return kvj(env.KALENDER, 'config', null); }
async function akPutConfig(env, cfg){
  cfg.updatedAt = new Date().toISOString();
  if (akApi(env)) return akFetch(env, '/api/config', { method:'PUT', body: JSON.stringify(cfg) });
  if (!env.KALENDER) throw new Error('Aktionskalender nicht verbunden');
  const old = await env.KALENDER.get('config'); if (old) await env.KALENDER.put('backup:' + new Date().toISOString(), old, { expirationTtl: 90 * 86400 });
  await env.KALENDER.put('config', JSON.stringify(cfg));
}
async function akListItems(env, PB){
  if (akApi(env)){ const j = await akFetch(env, '/api/aktionen?kind=aktionen'); return (j.items || []).map(m => ({ id:m.id, at:m.at, kind:m.kind, start:m.start })); }
  if (!env.KALENDER) return [];
  /* KV-Fallback: Aktionen über ihre Form erkennen ({ id, kind, name, config.start }), Schlüssel merken */
  let map = await kvj(PB, 'sync:akkeys', null);
  if (!map || Date.now() - (map.t || 0) > 6 * 3600e3){ map = { t: Date.now(), keys: {} }; let cur;
    do { const l = await env.KALENDER.list({ cursor: cur, limit: 1000 }); for (const k of l.keys){ if (/^(config|backup|session|user|order|stock)/i.test(k.name)) continue; const v = await kvj(env.KALENDER, k.name, null); if (v && v.id && v.config && v.config.start && v.name) map.keys[v.id] = k.name; } cur = l.list_complete ? null : l.cursor; } while (cur);
    if (PB) await PB.put('sync:akkeys', JSON.stringify(map)); }
  const out = []; for (const [id, key] of Object.entries(map.keys)){ const v = await kvj(env.KALENDER, key, null); if (v) out.push({ id, at: v.at, kind: v.kind, start: v.config && v.config.start, _v: v, _key: key }); }
  return out;
}
async function akGetItem(env, m){ if (m._v) return m._v; const j = await akFetch(env, '/api/aktionen?kind=aktionen&id=' + encodeURIComponent(m.id)); return j.item || null; }
async function akPutItem(env, m, obj){ if (akApi(env)) return akFetch(env, '/api/aktionen?kind=aktionen&id=' + encodeURIComponent(obj.id), { method:'PUT', body: JSON.stringify(obj) }); if (m._key) return env.KALENDER.put(m._key, JSON.stringify(obj)); }
const akOn = env => !!(akApi(env) || env.KALENDER);

function slim(c){ const x = JSON.parse(JSON.stringify(c || {})); delete x.imgs; delete x.dsu; delete x.codes; delete x.xstock; Object.values(x.extra || {}).forEach(e => { if (e) delete e.i; }); Object.values(x.pool || {}).forEach(e => { if (e){ delete e.img; delete e.dsId; } }); return x; }
/* Aktion → Strategic Task (Checkliste = Meilensteine) */
function akToTask(id, name, kind, c, base, url){
  const cl = Array.isArray(c.checklist) ? c.checklist : [], dates = cl.map(it => akClDate(c, it)), end = addDays(c.start, (c.count || 1) - 1);
  const dm = !!(c.dotm || DOTM_RE.test(String(c.title || '') + ' ' + name)), nd = cl.filter(x => x.done).length;
  const B = base || {};
  return { id:'ak-' + id, p:'P4', title:(dm ? '★ ' : '') + name, lever:'Aktion aus dem Aktionskalender · ' + c.start.slice(8,10) + '.' + c.start.slice(5,7) + '.–' + end.slice(8,10) + '.' + end.slice(5,7) + '.' + end.slice(0,4) + (c.pb && (c.pb.ch || c.pb.sub) ? ' · ' + [c.pb.ch, c.pb.sub].filter(Boolean).join(' · ') : ''),
    goal: B.goal || '', kpi: B.kpi || '', who: (c.pb && c.pb.rep) || B.who || 'Sales', start: [c.start].concat(dates).sort()[0], due: end,
    status: kind === 'archiv' || (cl.length && nd === cl.length) ? 'erledigt' : nd ? 'arbeit' : (B.status === 'blockiert' ? 'blockiert' : 'offen'), prog: cl.length ? Math.round(nd / cl.length * 100) : 0, prio: B.prio || 'mittel',
    supply: !dm, need: c.start, ms: cl.map((it, i) => { const o = (B.ms || []).find(m => m.id === 'ak:' + it.id) || {}; return { id:'ak:' + it.id, text: it.text, date: dates[i], who: it.who || '', done: !!it.done, mailedAt: o.mailedAt || null }; }),
    plan: B.plan || [], team: B.team || '', log: B.log || [], notes: B.notes || '', src:'Aktionskalender', ext:{ app:'aktionen', id, url }, upd: B.upd || null };
}
/* Häkchen aus Strategic Tasks zurück in die Checkliste (erledigt gewinnt) */
function backflow(task, c){ let ch = false; const cl = Array.isArray(c.checklist) ? c.checklist : []; (task.ms || []).forEach(m => { if (!m.done || !String(m.id).startsWith('ak:')) return; const it = cl.find(x => 'ak:' + x.id === m.id); if (it && !it.done){ it.done = true; it.doneAt = new Date().toISOString(); ch = true; } }); return ch; }

/* ---------- AD-App (D1, nur lesend): Tabellen automatisch erkennen ---------- */
async function adappKpis(env){
  const db = env.ADAPP_DB; if (!db) return null;
  try {
    const tabs = (await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").all()).results || [];
    for (const t of tabs){
      const cols = ((await db.prepare('PRAGMA table_info("' + t.name.replace(/"/g, '') + '")').all()).results || []).map(c => c.name);
      const pc = cols.find(c => /^(path|key|id|doc|docpath|k)$/i.test(c)); if (!pc) continue;
      const rows = (await db.prepare('SELECT substr("' + pc + '", 1, instr("' + pc + '" || \'/\', \'/\') - 1) AS coll, count(*) AS n FROM "' + t.name + '" GROUP BY coll').all()).results || [];
      const n = Object.fromEntries(rows.map(r => [r.coll, r.n])); if (!n.agreements && !n.visits && !n.plans && !n.targets) continue;
      return { table: t.name, kpis: [['Vereinbarungen', n.agreements], ['Besuchsberichte', n.visits], ['Planungen', n.plans], ['Kunden mit Zielen', n.targets], ['Änderungsanträge', n.changereq]].filter(x => x[1] != null).map(([label, value]) => ({ label, value })) };
    }
    return { kpis: [], note:'Keine passende Tabelle erkannt' };
  } catch(e){ return { kpis: [], note:'D1 nicht lesbar: ' + e.message }; }
}

/* ---------- Abgleich (Datendrehscheibe) ---------- */
async function runSync(env, why){
  const PB = env.PLAYBOOK; if (!PB) return { ok:false, log:['KV PLAYBOOK fehlt'] };
  const lock = await PB.get('sync:lock'); if (lock && Date.now() - +lock < 55e3) return { ok:false, log:['Abgleich läuft bereits'] };
  await PB.put('sync:lock', String(Date.now()), { expirationTtl: 60 });
  const log = [], t0 = today(), users = await kvj(PB, 'users', {}), groups = await kvj(PB, 'groups', {}), dir = directory(users, groups);
  let stock = await kvj(PB, 'stock', null), plan = env.STRATEGIE ? await kvj(env.STRATEGIE, 'plan', null) : null, planCh = false;
  try {
    /* 1) Verzeichnis → Strategic Tasks */
    if (plan){ plan.people = plan.people || {}; plan.settings = plan.settings || {}; const hp = Object.keys(dir).sort();
      hp.forEach(n => { const v = dir[n].join('; '); if (plan.people[n] !== v){ plan.people[n] = v; planCh = true; } });
      if (JSON.stringify(plan.settings.hubPeople || []) !== JSON.stringify(hp)){ plan.settings.hubPeople = hp; planCh = true; }
      log.push('Strategic Tasks: Verzeichnis ' + hp.length + ' Einträge'); }
    /* 2) Aktionskalender */
    if (akOn(env)){
      const url = (env.AK_URL || '').replace(/\/+$/, '') + '/admin';
      let cfg = await akGetConfig(env), cfgCh = false; var akCache = await kvj(PB, 'cache:akcfg', {});
      if (cfg){
        /* Verzeichnis → Playbook-Team und Verteiler (Supply Chain / Außendienst / Innendienst) */
        if (cfg.pbTeam && cfg.pbTeam.people){ Object.keys(cfg.pbTeam.people).forEach(n => { const v = dir[n] && dir[n].join(', '); if (v && cfg.pbTeam.people[n] !== v){ cfg.pbTeam.people[n] = v; cfgCh = true; } }); }
        const TL = { sc:'Supply Chain', ad:'Außendienst', id:'Innendienst' }; cfg.team = cfg.team || {};
        Object.entries(TL).forEach(([k, g]) => { if (!dir[g]) return; const want = dir[g].map(em => { const u = users[em]; return { pid: 'pb' + em.replace(/[^a-z0-9]/g, '').slice(0, 10), name: (u && u.name) || '', email: em }; }); if (JSON.stringify((cfg.team[k] || []).map(p => lc(p.email)).sort()) !== JSON.stringify(want.map(p => p.email).sort())){ cfg.team[k] = want; cfgCh = true; } });
        /* Excess/Aged Stock: neuere Liste gewinnt */
        const ax = cfg.xstock && cfg.xstock.rows && cfg.xstock.rows.length ? cfg.xstock : null;
        if (stock && (!ax || String(stock.at) > String(ax.at))){ cfg.xstock = { at: stock.at, src: stock.src + ' (Playbook)', rows: stock.rows }; cfgCh = true; log.push('Stock-Liste → Aktionskalender'); }
        else if (ax && (!stock || String(ax.at) > String(stock.at))){ stock = { at: ax.at, src: (ax.src || '') + ' (Aktionskalender)', rows: ax.rows, by:'Aktionskalender' }; await PB.put('stock', JSON.stringify(stock)); log.push('Stock-Liste aus dem Aktionskalender übernommen'); }
        /* Live-Planung als Aufgabe */
        if (plan && cfg.start){ const tk = (plan.tasks || []).find(x => x.id === 'ak-live'); if (tk && backflow(tk, cfg)) cfgCh = true; }
        if (cfgCh){ await akPutConfig(env, cfg); log.push('Aktionskalender-Planung aktualisiert'); }
        akCache.live = { name: cfg.title || 'Aktionskalender (live)', kind:'live', at: cfg.updatedAt || '', config: slim(cfg) };
        if (plan && cfg.start){ const i = plan.tasks.findIndex(x => x.id === 'ak-live'); const nt = akToTask('live', cfg.title || 'Aktionskalender (live)', 'live', cfg, i >= 0 ? plan.tasks[i] : null, url); if (i < 0){ plan.tasks.push(nt); planCh = true; } else if (JSON.stringify(plan.tasks[i]) !== JSON.stringify(nt)){ plan.tasks[i] = nt; planCh = true; } }
      }
      /* Geplante Aktionen ↔ Aufgaben */
      if (plan){
        const items = await akListItems(env, PB), seen = new Set(['ak-live']), cache = await kvj(PB, 'sync:akat', {}); let nUp = 0, nBack = 0;
        Object.keys(akCache).forEach(id => { if (id !== 'live' && !items.some(m => m.id === id)) delete akCache[id]; });
        for (const m of items){
          if (!m.start || m.start < addDays(t0, -60)) continue;
          const tid = 'ak-' + m.id; seen.add(tid); const i = plan.tasks.findIndex(x => x.id === tid), base = i >= 0 ? plan.tasks[i] : null;
          const needBack = base && (base.ms || []).some(x => x.done && String(x.id).startsWith('ak:'));
          if (base && cache[m.id] === m.at && !needBack && akCache[m.id]) continue;
          const obj = await akGetItem(env, m); if (!obj || !obj.config) continue; akCache[m.id] = { name: obj.name, kind: obj.kind, at: m.at, config: slim(obj.config) };
          if (base && backflow(base, obj.config)){ await akPutItem(env, m, obj); nBack++; }
          cache[m.id] = m.at;
          const nt = akToTask(m.id, obj.name || 'Aktion', obj.kind, obj.config, base, url);
          if (i < 0){ plan.tasks.push(nt); planCh = true; nUp++; } else if (JSON.stringify(base) !== JSON.stringify(nt)){ plan.tasks[i] = nt; planCh = true; nUp++; }
        }
        const before = plan.tasks.length; plan.tasks = plan.tasks.filter(x => !String(x.id).startsWith('ak-') || seen.has(x.id) || (x.plan && x.plan.length) || x.notes); if (plan.tasks.length !== before) planCh = true;
        await PB.put('sync:akat', JSON.stringify(cache)); await PB.put('cache:akcfg', JSON.stringify(akCache));
        log.push('Aktionen: ' + items.length + ' gelesen, ' + nUp + ' Aufgaben aktualisiert, ' + nBack + ' Häkchen zurückgeschrieben');
      }
    } else log.push('Aktionskalender nicht verbunden (AK_URL + AK_PASSWORD oder KV KALENDER)');
    if (plan && planCh){ plan.updatedAt = new Date().toISOString(); const old = await env.STRATEGIE.get('plan'); if (old) await env.STRATEGIE.put('backup:' + plan.updatedAt, old, { expirationTtl: 30 * 86400 }); await env.STRATEGIE.put('plan', JSON.stringify(plan)); log.push('Strategic Tasks gespeichert'); }
    /* 3) AD-App */
    const ad = await adappKpis(env); if (ad){ const f = await kvj(PB, 'feeds', {}); f.adapp = { at: new Date().toISOString(), kpis: ad.kpis, note: ad.note || '', src:'AD-App (D1)' }; await PB.put('feeds', JSON.stringify(f)); log.push('AD-App: ' + (ad.kpis.length ? ad.kpis.map(k => k.label + ' ' + k.value).join(', ') : (ad.note || 'keine Kennzahlen'))); }
  } catch(e){ log.push('Fehler: ' + e.message); }
  const st = { at: new Date().toISOString(), why, log }; await PB.put('sync:status', JSON.stringify(st)); await PB.delete('sync:lock');
  return Object.assign({ ok:true }, st);
}

/* ---------- Agents: laufen im Playbook (Cloudflare), regelbasiert, ohne KI-Dienst; Mails über Power Automate ---------- */
const AGENTS = {
  forecast:{ n:'Forecast-Agent', when:'7 Tage und 1 Tag vor jedem Forecast-Meeting (2. Dienstag)', to:'Supply Chain' },
  dotm:{ n:'Deal-of-the-Month-Agent', when:'am 1. Werktag des Monats und nach neuer Stock-Liste in der Planungswoche', to:'Produktmanagement / Sales' },
  termin:{ n:'Termin- & Überfällig-Agent', when:'werktags: je Person überfällige und kommende Schritte (7 Tage); montags Wochenbericht an die Admins', to:'die jeweiligen Verantwortlichen' },
  planung:{ n:'Aktions-Planungs-Agent', when:'werktags: prüft alle Aktionen auf Lücken und Konflikte, meldet neue Punkte', to:'Verantwortliche der Aktion' } };
const AGT_DEF = { on:{ forecast:true, dotm:true, termin:true, planung:true }, mailFlowUrl:'', to:{}, dotmTop:8, dotmCreate:true, weekly:true };
const escH = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
const fmtA = s => isIso(s) ? s.slice(8,10) + '.' + s.slice(5,7) + '.' + s.slice(0,4) : '–';
const MON = ['Jänner','Februar','März','April','Mai','Juni','Juli','August','September','Oktober','November','Dezember'];
const tbl = (head, rows) => '<table style="border-collapse:collapse;font:14px Arial,sans-serif"><tr>' + head.map(h => '<th style="text-align:left;border-bottom:2px solid #0b4ea2;padding:4px 8px">' + escH(h) + '</th>').join('') + '</tr>' + rows.map(r => '<tr>' + r.map(c => '<td style="border-bottom:1px solid #ddd;padding:4px 8px;vertical-align:top">' + c + '</td>').join('') + '</tr>').join('') + '</table>';
function resolve(dir, who){ const out = []; String(who || '').split(/\s*(?:\/|,|;|\+|&|·|\bund\b)\s*/i).map(x => x.trim()).filter(Boolean).forEach(n => { if (/^\S+@\S+\.\S+$/.test(n)) out.push(lc(n)); else { const k = Object.keys(dir).find(k => lc(k) === lc(n)); if (k) dir[k].forEach(m => out.push(m)); } }); return [...new Set(out)]; }
async function sendMail(cfg, to, subject, html, extra){
  if (!cfg.mailFlowUrl || !to.length) return false;
  await fetch(cfg.mailFlowUrl, { method:'POST', headers:{ 'content-type':'application/json' }, body: JSON.stringify({ source:'beko-playbook', type:'mail', version:1, sentAt: new Date().toISOString(), mail: Object.assign({ to: to.join(';'), cc:'', subject, body: html }, extra || {}) }) });
  return true;
}
/* Katalog (Marke, Kategorie, Modell, UVP) aus der Seite des Aktionskalenders, einmal täglich */
async function catalog(env){
  const PB = env.PLAYBOOK, c = await kvj(PB, 'cache:cat', null); if (c && Date.now() - c.t < 86400e3) return c.list;
  if (!env.AK_URL) return (c && c.list) || [];
  try { const html = await (await fetch(env.AK_URL.replace(/\/+$/, '') + '/')).text(); const m = html.match(/<script type="application\/json" id="cat">([\s\S]*?)<\/script>/); if (!m) return (c && c.list) || [];
    const list = JSON.parse(m[1]).map(p => ({ k: p.b + '|' + p.m, b: p.b, c: p.c, m: p.m, u: p.u })); await PB.put('cache:cat', JSON.stringify({ t: Date.now(), list })); return list; } catch(e){ return (c && c.list) || []; }
}
const nrm = v => String(v ?? '').toUpperCase().replace(/[^A-Z0-9]/g, '');
function matchCat(cat, s, n){ const a = nrm(s), b = nrm(n); let p = cat.find(x => nrm(x.m) === a || nrm(x.m) === b); if (!p) p = cat.find(x => { const m = nrm(x.m); return m.length >= 6 && ((a && (a.includes(m) || (a.length >= 6 && m.includes(a)))) || (b && b.includes(m))); }); return p || null; }
const qtyOf = c => { const q = {}; (c.ranges || []).forEach(r => { if (r && r.k) q[r.k] = (q[r.k] || 0) + (+r.qty || 0); }); Object.values(c.days || {}).forEach(d => { if (d && d.k) q[d.k] = (q[d.k] || 0) + (+d.qty || 0); }); return q; };
const kname = (cat, k) => { const p = cat.find(x => x.k === k); return p ? p.b + ' ' + p.m : String(k).replace('|', ' '); };

async function agentForecast(env, ctx){
  const t0 = today(), y = +t0.slice(0,4), m = +t0.slice(5,7); let d = fcMeeting(y, m); if (d < t0) d = fcMeeting(y, m + 1);
  const days = Math.round((toU(d) - toU(t0)) / 864e5), due = days === 7 || days === 1;
  const plan = await kvj(env.STRATEGIE, 'plan', { tasks: [] }), ak = await kvj(env.PLAYBOOK, 'cache:akcfg', {}), cat = await catalog(env);
  const tasks = (plan.tasks || []).filter(t => t.supply && t.status !== 'erledigt' && fcDate(t.need || t.start, plan.settings && plan.settings.ltWeeks) === d);
  const rows = [], gaps = [], owners = [];
  tasks.forEach(t => { owners.push(t.who); const a = t.ext && t.ext.app === 'aktionen' ? ak[t.ext.id] : null;
    if (a){ const q = qtyOf(a.config), ks = Object.keys(q); if (!ks.length) gaps.push([escH(t.title), 'noch keine Geräte/Mengen in der Aktion']); ks.forEach(k => rows.push([escH(kname(cat, k)), String(q[k] || '<b style="color:#c00">fehlt</b>'), escH(t.title), fmtA(a.config.start)])); }
    else rows.push(['–', '<i>Mengen in der Aufgabe klären</i>', escH(t.title), fmtA(t.need || t.start)]);
    (t.ms || []).filter(x => !x.done && x.date && x.date <= d).forEach(x => gaps.push([escH(t.title), escH(x.text) + ' (fällig ' + fmtA(x.date) + (x.who ? ', ' + escH(x.who) : '') + ')'])); });
  const mon = (() => { const mm = +d.slice(5,7) + 2; return MON[((mm - 1) % 12)] + ' ' + (+d.slice(0,4) + (mm > 12 ? 1 : 0)); })();
  const html = '<p>Forecast-Meeting <b>' + fmtA(d) + '</b> – Mengen für ' + mon + ' (8 Wochen Lieferzeit). ' + tasks.length + ' mengenrelevante Aktionen/Aufgaben.</p>' + (rows.length ? tbl(['Gerät', 'Menge', 'Aktion / Aufgabe', 'Start'], rows) : '<p>Keine mengenrelevanten Aktionen für dieses Meeting.</p>') + (gaps.length ? '<h3>Noch offen vor dem Meeting</h3>' + tbl(['Aktion / Aufgabe', 'Offener Schritt'], gaps) : '');
  return { due, key:'fc:' + d + ':' + days, subject:'Forecast-Meeting ' + fmtA(d) + ': Mengen für ' + mon, html, to:{ groups:['Supply Chain'], who: owners }, summary: tasks.length + ' Aktionen/Aufgaben · ' + rows.length + ' Mengenzeilen · ' + gaps.length + ' offene Schritte · Meeting in ' + days + ' Tagen' };
}
async function agentDotm(env, ctx, cfgA){
  const t0 = today(), stock = await kvj(env.PLAYBOOK, 'stock', null), cat = await catalog(env), ak = await kvj(env.PLAYBOOK, 'cache:akcfg', {});
  /* Zielmonat: laufender Monat bis zum Ende der Planungswoche, danach der nächste Monat */
  let fw = firstWd(t0); if (t0 > addWd(fw, 3)){ const y = +t0.slice(0,4), m = +t0.slice(5,7); fw = firstWd(m === 12 ? (y + 1) + '-01-01' : y + '-' + pad(m + 1) + '-01'); }
  const last = await kvj(env.PLAYBOOK, 'agents:dotmstock', ''), fresh = stock && String(stock.at) !== last && t0 >= fw && t0 <= addWd(fw, 3);
  const due = t0 === fw || fresh;
  const ym = fw.slice(0,7), name = 'Deal of the Month ' + MON[+ym.slice(5,7) - 1] + ' ' + ym.slice(0,4);
  if (!stock || !(stock.rows || []).length) return { due, key:'dm:' + ym, subject: name + ': Stock-Liste fehlt', html:'<p>Für den Deal of the Month ' + escH(MON[+ym.slice(5,7) - 1]) + ' liegt noch keine Excess/Aged-Stock-Liste vor. Bitte im Playbook (Daten & Schnittstellen) oder im Aktionskalender hochladen.</p>', to:{ groups:['Supply Chain'] }, summary:'keine Stock-Liste' };
  const rows = stock.rows.map(r => Object.assign({}, r, { p: matchCat(cat, r.s, r.n) })).filter(r => r.p).sort((a, b) => ((b.a ?? -1) >= 180) - ((a.a ?? -1) >= 180) || (b.a ?? -1) - (a.a ?? -1) || b.q - a.q);
  const top = rows.slice(0, Math.max(1, +cfgA.dotmTop || 8));
  const exists = Object.entries(ak).find(([id, x]) => x && x.kind !== 'archiv' && x.name === name);
  let created = '';
  if (!exists && top.length && cfgA.dotmCreate && env.AK_URL && env.AK_PASSWORD && !ctx.dry){
    let start = ym + '-15'; while (!isWd(start)) start = addDays(start, 1);
    const end = fromU(Date.UTC(+ym.slice(0,4), +ym.slice(5,7), 0)), count = Math.round((toU(end) - toU(start)) / 864e5) + 1, id = 'a-' + Date.now().toString(36) + 'pb';
    const L = [['xs','Excess/Aged-Stock-Liste aktualisieren und hochladen','ms',0,'Supply Chain'],['sel','Aktionsgeräte aus Excess/Aged Stock auswählen','ms',1,'Sales / Produktmanagement'],['neg','Customer Negotiation (Kundenverhandlung)','ms',2,'Sales'],['calc','Aktions-HEK kalkulieren und freigeben','ms',3,'Sales / Controlling'],['fly','Flyer und Händlerinfo erstellen','ms',5,'Marketing'],['on','Deal online stellen und Händler informieren','before',1,'Sales'],['done','Restbestand prüfen und Ergebnis auswerten','after',3,'Sales / Supply Chain']];
    const config = { title: name, subtitle:'', start, count, theme:'classic', dotm:true, art:'si', lead: Math.max(0, Math.round((toU(start) - toU(firstWd(start))) / 864e5)), days:{}, pool: Object.fromEntries(top.map(r => [r.p.k, { qty: r.q }])), ranges: top.map((r, i) => ({ id: 'pb' + i, k: r.p.k, full:true, from:start, to:end, hek:null, price:null, qty:r.q })), extra:{}, example:false, orderEmail:'order.austria@beko.com',
      checklist: L.map(x => ({ id:'dm-' + x[0], text:x[1], when:x[2], days:x[3], who:x[4], done:false, doneAt:null })) };
    try { await akFetch(env, '/api/aktionen?kind=aktionen&id=' + encodeURIComponent(id), { method:'PUT', body: JSON.stringify({ id, kind:'geplant', name, at: new Date().toISOString(), by:'Playbook-Agent', byName:'Deal-of-the-Month-Agent', config }) }); created = id; } catch(e){ created = 'Fehler: ' + e.message; }
  }
  if (!ctx.dry && fresh) await env.PLAYBOOK.put('agents:dotmstock', JSON.stringify(String(stock.at)));
  const html = '<p>' + escH(name) + ': Vorschlag aus der Excess/Aged-Stock-Liste vom ' + fmtA(String(stock.at).slice(0,10)) + ' (' + stock.rows.length + ' Materialien, ' + rows.length + ' im Aktionssortiment). Sortiert: aged (ab 180 Tagen) zuerst, dann Lageralter und Menge.</p>' +
    tbl(['#', 'Gerät', 'Kategorie', 'Lager', 'Lageralter', 'UVP'], top.map((r, i) => [String(i + 1), '<b>' + escH(r.p.b + ' ' + r.p.m) + '</b>', escH(r.p.c), String(r.q), r.a == null ? '–' : (r.a >= 180 ? '<b style="color:#c00">' + r.a + ' Tage</b>' : r.a + ' Tage'), r.p.u ? escH(String(r.p.u)) + ' €' : '–'])) +
    '<p>' + (exists ? 'Die Aktion „' + escH(name) + '“ gibt es bereits – Geräte dort unter Planung auswählen.' : created && !created.startsWith('Fehler') ? 'Die Aktion „' + escH(name) + '“ wurde mit diesen Geräten im Aktionskalender angelegt (Planung) – Aktions-HEK eintragen, kalkulieren, freigeben.' : created ? escH(created) : 'Aktion bitte im Aktionskalender unter Planung → „★ Deal of the Month“ anlegen.') + '</p>' + (env.AK_URL ? '<p><a href="' + escH(env.AK_URL.replace(/\/+$/, '') + '/admin') + '">Zum Aktionskalender</a></p>' : '');
  return { due, key:'dm:' + ym + ':' + String(stock.at), subject: name + ': ' + top.length + ' Geräte vorgeschlagen', html, to:{ groups:['Produktmanagement', 'Sales'] }, summary: top.length + ' Geräte vorgeschlagen' + (exists ? ' · Aktion existiert' : created ? ' · Aktion angelegt' : '') };
}
async function agentTermin(env, ctx){
  const t0 = today(), wd = isWd(t0), monday = dow(t0) === 1, plan = await kvj(env.STRATEGIE, 'plan', { tasks: [] }), dir = directory(await kvj(env.PLAYBOOK, 'users', {}), await kvj(env.PLAYBOOK, 'groups', {}));
  const ev = stEvents(plan, t0).filter(e => e.late || e.date <= addDays(t0, 7));
  const per = {}; ev.forEach(e => resolve(dir, e.who).forEach(m => (per[m] = per[m] || []).push(e)));
  const mails = Object.entries(per).map(([m, l]) => { l.sort((a, b) => a.date < b.date ? -1 : 1); const late = l.filter(e => e.late);
    return { to:[m], subject:'Deine Termine: ' + late.length + ' überfällig, ' + (l.length - late.length) + ' in den nächsten 7 Tagen', html:'<p>Stand ' + fmtA(t0) + ' aus Aktionskalender und Strategic Tasks:</p>' + tbl(['Datum', 'Schritt', 'App'], l.map(e => [(e.late ? '<b style="color:#c00">' : '') + fmtA(e.date) + (e.late ? '</b>' : ''), escH(e.text), e.app === 'aktionen' ? 'Aktionskalender' : 'Strategic Tasks'])) }; });
  const lateAll = ev.filter(e => e.late), noOwner = ev.filter(e => !resolve(dir, e.who).length);
  const weekly = monday ? { subject:'Wochenbericht Playbook ' + fmtA(t0), html:'<p>' + lateAll.length + ' überfällige Schritte, ' + (ev.length - lateAll.length) + ' in den nächsten 7 Tagen, ' + noOwner.length + ' ohne zuordenbare E-Mail.</p>' + (lateAll.length ? tbl(['Datum', 'Schritt', 'Verantwortlich'], lateAll.slice(0, 40).map(e => [fmtA(e.date), escH(e.text), escH(e.who || '–')])) : '') } : null;
  return { due: wd, key:'tm:' + t0, mails, weekly, summary: Object.keys(per).length + ' Personen · ' + lateAll.length + ' überfällig · ' + noOwner.length + ' ohne E-Mail', html: tbl(['Person', 'Termine'], Object.entries(per).map(([m, l]) => [escH(m), l.length + ' (' + l.filter(e => e.late).length + ' überfällig)'])) };
}
async function agentPlanung(env, ctx){
  const t0 = today(), ak = await kvj(env.PLAYBOOK, 'cache:akcfg', {}), cat = await catalog(env), dir = directory(await kvj(env.PLAYBOOK, 'users', {}), await kvj(env.PLAYBOOK, 'groups', {}));
  const issues = [], acts = Object.entries(ak).filter(([id, x]) => x && x.config && x.config.start && x.kind !== 'archiv' && addDays(x.config.start, (x.config.count || 1) - 1) >= t0);
  acts.forEach(([id, x]) => { const c = x.config, cl = c.checklist || [], dm = !!(c.dotm || DOTM_RE.test(String(c.title || '') + ' ' + x.name)), end = addDays(c.start, (c.count || 1) - 1), who = (c.pb && c.pb.rep) || '';
    const add = (lvl, txt) => issues.push({ id, name: x.name, lvl, txt, who: who || (cl.find(i => /negotiat|kundenverhandl/i.test(i.text)) || {}).who || 'Sales' });
    if (!dm){ const f = fcDate(c.start, 8), pre = cl.find(i => /pre.?order|mengen fix|forecast-meeting/i.test(i.text) || i.id === 'fc-meet' || i.id === 'pb-pre'); if (f && f < t0 && pre && !pre.done && c.start > t0) add('rot', 'Forecast-Meeting ' + fmtA(f) + ' verpasst – Mengen nur aus Lager oder Sonderfreigabe Supply Chain'); }
    const neg = cl.find(i => /negotiat|kundenverhandl/i.test(i.text)), pre = cl.find(i => /pre.?order/i.test(i.text));
    if (!neg) add('gelb', 'Customer Negotiation fehlt in der Checkliste'); else if (pre && akClDate(c, neg) >= akClDate(c, pre)) add('gelb', 'Customer Negotiation liegt nicht vor der Pre-Order');
    if (dm){ const fw = firstWd(c.start); if (c.start < addWd(fw, 5)) add('gelb', 'Deal of the Month startet vor Ende der Planungswoche'); if (end.slice(0,7) !== c.start.slice(0,7)) add('gelb', 'Deal of the Month läuft über das Monatsende'); }
    const ks = Object.keys(qtyOf(c)); if (!ks.length && c.start <= addDays(t0, 42)) add('gelb', 'Noch keine Geräte in der Aktion (Start ' + fmtA(c.start) + ')');
    if (c.start <= addDays(t0, 21)){ const noPrice = (c.ranges || []).filter(r => r.price == null).map(r => kname(cat, r.k)).concat(Object.values(c.days || {}).filter(d => d && d.k && d.price == null).map(d => kname(cat, d.k))); if (noPrice.length) add('rot', 'Aktions-HEK fehlt: ' + [...new Set(noPrice)].slice(0, 6).join(', ')); }
    cl.filter(i => !i.done && akClDate(c, i) < t0).slice(0, 3).forEach(i => add('gelb', 'Überfällig: ' + i.text + ' (' + fmtA(akClDate(c, i)) + ')'));
    const unres = [...new Set(cl.filter(i => !i.done && i.who && !resolve(dir, i.who).length).map(i => i.who))]; if (unres.length) add('grau', 'Keine E-Mail im Verzeichnis für: ' + unres.slice(0, 5).join(', '));
  });
  /* Überlagerung: dasselbe Gerät in zwei Aktionen zur selben Zeit */
  const span = (c, k) => { const s = []; (c.ranges || []).forEach(r => { if (r.k === k) s.push([r.from || c.start, r.to || addDays(c.start, (c.count || 1) - 1)]); }); Object.entries(c.days || {}).forEach(([d, x]) => { if (x && x.k === k) s.push([d, d]); }); return s; };
  for (let i = 0; i < acts.length; i++) for (let j = i + 1; j < acts.length; j++){ const A = acts[i][1].config, B = acts[j][1].config; Object.keys(qtyOf(A)).filter(k => k in qtyOf(B)).forEach(k => { if (span(A, k).some(a => span(B, k).some(b => a[0] <= b[1] && b[0] <= a[1]))) issues.push({ id: acts[i][0], name: acts[i][1].name, lvl:'gelb', txt:'Überlagerung mit „' + acts[j][1].name + '“: ' + kname(cat, k) + ' (ein Mehrwert pro Gerät)', who:'Sales' }); }); }
  const seen = await kvj(env.PLAYBOOK, 'agents:seen', {}), fresh = issues.filter(x => !seen[x.id + '|' + x.txt]);
  const byWho = {}; fresh.forEach(x => resolve(dir, x.who).forEach(m => (byWho[m] = byWho[m] || []).push(x)));
  const mails = Object.entries(byWho).map(([m, l]) => ({ to:[m], subject:'Aktionsplanung: ' + l.length + ' neue Hinweise', html: tbl(['Aktion', 'Hinweis'], l.map(x => [escH(x.name), (x.lvl === 'rot' ? '<b style="color:#c00">' : '') + escH(x.txt) + (x.lvl === 'rot' ? '</b>' : '')])) }));
  return { due: isWd(t0), key:'pl:' + t0, mails, markSeen: fresh.map(x => x.id + '|' + x.txt), summary: acts.length + ' Aktionen geprüft · ' + issues.length + ' Hinweise (' + fresh.length + ' neu)', html: issues.length ? tbl(['Aktion', 'Stufe', 'Hinweis'], issues.map(x => [escH(x.name), x.lvl, escH(x.txt)])) : '<p>Keine Auffälligkeiten.</p>' };
}
async function runAgent(env, a, opt){
  const PB = env.PLAYBOOK, cfgA = Object.assign({}, AGT_DEF, await kvj(PB, 'agents', {})), on = Object.assign({}, AGT_DEF.on, cfgA.on || {}), ctx = { dry: !!opt.dry };
  if (!AGENTS[a]) return { error:'unbekannt' };
  if (!on[a] && !opt.force) return { agent:a, skipped:'ausgeschaltet' };
  const users = await kvj(PB, 'users', {}), dir = directory(users, await kvj(PB, 'groups', {}));
  const r = await ({ forecast: agentForecast, dotm: agentDotm, termin: agentTermin, planung: agentPlanung })[a](env, ctx, cfgA);
  const sent = await kvj(PB, 'agents:sent', {}), out = { agent:a, at: new Date().toISOString(), dry: ctx.dry, due: r.due, summary: r.summary, html: r.html, subject: r.subject || '', recipients: [], mailed: 0 };
  const go = !ctx.dry && (r.due || opt.force) && !sent[r.key];
  const extraTo = String((cfgA.to || {})[a] || '').trim();
  if (r.mails){ for (const m of r.mails){ out.recipients.push(...m.to); if (go && await sendMail(cfgA, m.to, m.subject, m.html)) out.mailed++; } }
  else if (r.subject){ const to = [...new Set([].concat(...(r.to.groups || []).map(g => dir[g] || []), ...(r.to.who || []).map(w => resolve(dir, w)), resolve(dir, extraTo)))]; out.recipients = to; if (go && await sendMail(cfgA, to, r.subject, r.html)) out.mailed++; }
  if (r.weekly && cfgA.weekly){ const adm = [...new Set(list(env.ADMIN_EMAILS).concat(Object.entries(users).filter(([m, u]) => u.active !== false && (ROLES[u.role] || {}).admin).map(([m]) => m)))]; if (go && await sendMail(cfgA, adm, r.weekly.subject, r.weekly.html)) out.mailed++; out.weekly = true; }
  if (go){ sent[r.key] = out.at; const keys = Object.keys(sent).sort(); keys.slice(0, Math.max(0, keys.length - 400)).forEach(k => delete sent[k]); await PB.put('agents:sent', JSON.stringify(sent));
    if (r.markSeen && r.markSeen.length){ const seen = await kvj(PB, 'agents:seen', {}); r.markSeen.forEach(k => seen[k] = out.at); await PB.put('agents:seen', JSON.stringify(seen)); } }
  if (!cfgA.mailFlowUrl) out.note = 'Keine Mail-Flow-Adresse eingetragen – Ergebnis nur im Playbook';
  const last = await kvj(PB, 'agents:last', {}); last[a] = out; await PB.put('agents:last', JSON.stringify(last));
  return out;
}
async function runAgents(env, opt){ const res = []; try { await runSync(env, 'Agents'); } catch(e) {} for (const a of Object.keys(AGENTS)) res.push(await runAgent(env, a, opt || {})); return res; }

/* ---------- Zugänge → Cloudflare-Access-Gruppen (optional) ---------- */
async function syncAccessGroups(env, users){
  if (!env.CF_API_TOKEN || !env.CF_ACCOUNT_ID || !env.ACCESS_GROUPS) return [];
  let map; try { map = JSON.parse(env.ACCESS_GROUPS); } catch(e){ return ['ACCESS_GROUPS ist kein gültiges JSON']; }
  const out = [], base = 'https://api.cloudflare.com/client/v4/accounts/' + env.CF_ACCOUNT_ID + '/access/groups/', H = { authorization:'Bearer ' + env.CF_API_TOKEN, 'content-type':'application/json' };
  const admins = list(env.ADMIN_EMAILS);
  for (const [app, gid] of Object.entries(map)){
    if (!APPS.includes(app) && app !== 'playbook') continue;
    const emails = [...new Set(Object.entries(users).filter(([em, u]) => u.active !== false && (app === 'playbook' || perms(u)[app] !== N)).map(([em]) => em).concat(admins))];
    try { const g = await (await fetch(base + gid, { headers: H })).json(); const name = (g.result && g.result.name) || ('Playbook ' + app);
      const r = await fetch(base + gid, { method:'PUT', headers: H, body: JSON.stringify({ name, include: emails.map(email => ({ email: { email } })) }) });
      out.push(app + ': ' + (r.ok ? emails.length + ' Personen' : 'Fehler ' + r.status)); } catch(e){ out.push(app + ': ' + e.message); }
  }
  return out;
}

/* ---------- Strategic Tasks API (/strategie/api/…) ---------- */
async function stApi(req, env, path, ctx){
  if (path === '/api/ping') return J({ app: 'strategic-tasks', ok: true, sso: sso(env), portal: true });
  if (path !== '/api/plan') return J({ error: 'not found' }, 404);
  if (!env.STRATEGIE) return J({ error: 'KV-Bindung STRATEGIE fehlt' }, 500);
  const w = await who(req, env); if (!w || w.perms.strategie === N){ await slow(); return J({ error: 'auth' }, w ? 403 : 401); }
  if (req.method === 'GET'){ const plan = await env.STRATEGIE.get('plan', 'json'); return J({ plan, canEdit: w.perms.strategie === E, user: w.name }); }
  if (req.method === 'PUT'){
    if (w.perms.strategie !== E) return J({ error: 'nur lesen' }, 403);
    const txt = await req.text(); if (txt.length > 2_000_000) return J({ error: 'zu groß' }, 413);
    let plan; try { plan = JSON.parse(txt); } catch(e){ return J({ error: 'json' }, 400); }
    if (!plan || !Array.isArray(plan.tasks)) return J({ error: 'format' }, 400);
    const old = await env.STRATEGIE.get('plan'); if (old) await env.STRATEGIE.put('backup:' + new Date().toISOString(), old, { expirationTtl: 90 * 86400 });
    await env.STRATEGIE.put('plan', JSON.stringify(plan));
    /* Häkchen bei Aktionen sofort zurück in den Aktionskalender */
    if (ctx && akOn(env) && plan.tasks.some(t => String(t.id).startsWith('ak-') && (t.ms || []).some(m => m.done))) ctx.waitUntil(runSync(env, 'Strategic Tasks gespeichert'));
    return J({ ok: true, updatedAt: plan.updatedAt || null });
  }
  return J({ error: 'method' }, 405);
}

/* ---------- Cockpit ---------- */
function stEvents(plan, t0){
  const out = [], lt = plan.settings && plan.settings.ltWeeks;
  (plan.tasks || []).forEach(t => {
    if (t.status === 'erledigt' || t.status === 'verschoben') return;
    const app = t.ext && t.ext.app === 'aktionen' ? 'aktionen' : 'strategie';
    (t.ms || []).forEach(m => { if (m.date && !m.done) out.push({ app, date: m.date, text: m.text + ' – ' + t.title, who: m.who || t.who }); });
    if (t.due && app === 'strategie') out.push({ app, date: t.due, text: 'Fällig: ' + t.title, who: t.who });
    if (t.supply){ const f = fcDate(t.need || t.start, lt); if (f) out.push({ app, date: f, text: '◆ Mengen fix: ' + t.title, who: (t.who ? t.who + ' / ' : '') + 'Supply Chain' }); }
    const P = t.plan || []; P.forEach((r, i) => { const parent = i + 1 < P.length && P[i + 1].lvl > r.lvl; if (parent) return; const d = r.ms ? (r.start || r.end) : (r.end || r.start); if (d && r.prog < 100 && r.st !== 'erledigt') out.push({ app, date: d, text: (r.ms ? '◆ ' : '') + r.name + ' – ' + t.title, who: r.who || t.who }); });
  });
  return out.map(e => Object.assign(e, { late: e.date < t0 }));
}
async function cockpit(env, w){
  const t0 = today(), horizon = addDays(t0, 21), c = { events: [], counts: {}, feeds: {} };
  if (env.STRATEGIE && (w.perms.strategie !== N || w.perms.aktionen !== N)){ const p = await kvj(env.STRATEGIE, 'plan', null); if (p){
    const ev = stEvents(p, t0).filter(e => w.perms[e.app] !== N);
    const own = (p.tasks || []).filter(t => !(t.ext && t.ext.app) && t.status !== 'erledigt' && t.status !== 'verschoben'), acts = (p.tasks || []).filter(t => t.ext && t.ext.app === 'aktionen' && t.status !== 'erledigt');
    const nl = ev.filter(e => e.late && e.app === 'strategie').length; c.counts.strategie = own.length + ' offen' + (nl ? ' · ' + nl + (nl === 1 ? ' Termin' : ' Termine') + ' überfällig' : '');
    if (acts.length) c.counts.aktionen = acts.length + ' Aktionen in Planung';
    c.events.push(...ev.filter(e => e.late).slice(0, 15), ...ev.filter(e => !e.late && e.date <= horizon)); } }
  const stock = await kvj(env.PLAYBOOK, 'stock', null); if (stock && w.perms.daten !== N) c.xstock = { at: stock.at, n: (stock.rows || []).length, src: stock.src };
  const feeds = await kvj(env.PLAYBOOK, 'feeds', {}); Object.entries(feeds).forEach(([k, f]) => { if (w.perms[k] && w.perms[k] !== N) c.feeds[k] = f; });
  c.events.sort((a, b) => a.date < b.date ? -1 : 1); c.events = c.events.slice(0, 60);
  return c;
}

/* ---------- Portal-API ---------- */
async function portalApi(req, env, path, ctx){
  const PB = env.PLAYBOOK, url = new URL(req.url);
  if (path === '/api/me'){ const u = await accessUser(req, env); return J({ app: 'beko-playbook', user: u, open: !!u }); }
  /* Zeitsteuerung der Agents (Cron-Worker, Schlüssel HUB_KEY) */
  if (path === '/api/agents/cron'){
    if (!env.HUB_KEY || !(await same(req.headers.get('x-hub-key') || '', env.HUB_KEY))){ await slow(); return J({ error:'auth' }, 401); }
    return J({ ok:true, results: (await runAgents(env, {})).map(r => ({ agent: r.agent, summary: r.summary, mailed: r.mailed, skipped: r.skipped })) });
  }
  /* Schnittstelle für andere Apps (Server zu Server, Schlüssel HUB_KEY) */
  if (path.startsWith('/api/hub/')){
    if (!env.HUB_KEY || !(await same(req.headers.get('x-hub-key') || '', env.HUB_KEY))){ await slow(); return J({ error:'auth' }, 401); }
    if (path === '/api/hub/directory') return J({ directory: directory(await kvj(PB, 'users', {}), await kvj(PB, 'groups', {})) });
    if (path === '/api/hub/stock') return J({ stock: await kvj(PB, 'stock', null) });
    const m = path.match(/^\/api\/hub\/feed\/([a-z]{2,10})$/);
    if (m && req.method === 'POST'){ if (!APPS.includes(m[1])) return J({ error:'app' }, 400); let b; try { b = await req.json(); } catch(e){ return J({ error:'json' }, 400); }
      const f = await kvj(PB, 'feeds', {}); f[m[1]] = { at: new Date().toISOString(), kpis: (b.kpis || []).slice(0, 12).map(k => ({ label: String(k.label || '').slice(0, 60), value: String(k.value ?? '').slice(0, 40), hint: String(k.hint || '').slice(0, 80) })), events: (b.events || []).slice(0, 30).filter(e => isIso(e.date)).map(e => ({ date: e.date, text: String(e.text || '').slice(0, 140), who: String(e.who || '').slice(0, 80) })), src: m[1] };
      await PB.put('feeds', JSON.stringify(f)); return J({ ok:true }); }
    return J({ error:'not found' }, 404);
  }
  const w = await who(req, env); if (!w){ await slow(); return J({ error: 'auth' }, 401); }
  if (!PB) return J({ error: 'KV-Bindung PLAYBOOK fehlt' }, 500);
  const me = { email: w.email, name: w.name, role: w.role, admin: w.admin, perms: w.perms, unknown: !!w.unknown };
  if (path === '/api/portal' && req.method === 'GET'){
    const st = await kvj(PB, 'sync:status', null);
    if (ctx && (!st || Date.now() - Date.parse(st.at) > 10 * 60e3)) ctx.waitUntil(runSync(env, 'automatisch'));
    const out = { cfg: await kvj(PB, 'portal', { urls: {} }), cockpit: await cockpit(env, w), me, canEdit: w.admin, roles: Object.fromEntries(Object.entries(ROLES).map(([k, r]) => [k, { n: r.n, admin: !!r.admin, a: r.a }])), apps: APPS, sync: st,
      connectors: { strategie: !!env.STRATEGIE, aktionen: akApi(env) ? 'API' : env.KALENDER ? 'KV' : '', adapp: !!env.ADAPP_DB, hub: !!env.HUB_KEY, accessGroups: !!(env.CF_API_TOKEN && env.ACCESS_GROUPS), sso: sso(env) } };
    if (w.admin){ out.users = await kvj(PB, 'users', {}); out.groups = await kvj(PB, 'groups', {}); }
    if (!w.unknown) out.directory = directory(await kvj(PB, 'users', {}), await kvj(PB, 'groups', {}));
    const s = await kvj(PB, 'stock', null); if (s && w.perms.daten !== N) out.stock = s;
    return J(out);
  }
  if (path === '/api/portal' && req.method === 'PUT'){
    if (!w.admin) return J({ error: 'nur Admin' }, 403);
    let cfg; try { cfg = JSON.parse(await req.text()); } catch(e){ return J({ error: 'json' }, 400); }
    const urls = {}; Object.entries((cfg && cfg.urls) || {}).forEach(([k, v]) => { v = String(v || '').trim(); if (/^[a-z0-9]{1,20}$/.test(k) && (v === '' || /^https:\/\/\S+$/.test(v) || /^\/\S*$/.test(v))) urls[k] = v; });
    await PB.put('portal', JSON.stringify({ urls })); return J({ ok: true });
  }
  if (path === '/api/access' && req.method === 'PUT'){
    if (!w.admin) return J({ error: 'nur Admin' }, 403);
    let b; try { b = await req.json(); } catch(e){ return J({ error: 'json' }, 400); }
    const users = {}; Object.entries(b.users || {}).forEach(([em, u]) => { em = lc(em); if (!/^\S+@\S+\.\S+$/.test(em)) return; const apps = {}; Object.entries((u && u.apps) || {}).forEach(([k, v]) => { if (APPS.includes(k) && [E, V, N].includes(v)) apps[k] = v; });
      users[em] = { name: String(u.name || '').slice(0, 80), dept: String(u.dept || '').slice(0, 120), role: ROLES[u.role] ? u.role : 'lesen', apps, active: u.active !== false }; });
    const groups = {}; Object.entries(b.groups || {}).forEach(([g, x]) => { g = String(g).trim().slice(0, 60); if (g) groups[g] = { emails: list(x && x.emails).filter(e => /@/.test(e)).join('; ') }; });
    await PB.put('users', JSON.stringify(users)); await PB.put('groups', JSON.stringify(groups));
    const acc = await syncAccessGroups(env, users); if (ctx) ctx.waitUntil(runSync(env, 'Zugänge/Verzeichnis geändert'));
    return J({ ok: true, access: acc });
  }
  if (path === '/api/stock' && req.method === 'PUT'){
    if (w.perms.daten !== E) return J({ error: 'keine Berechtigung' }, 403);
    let b; try { b = await req.json(); } catch(e){ return J({ error: 'json' }, 400); }
    const rows = (b.rows || []).slice(0, 5000).map(r => ({ s: String(r.s || '').slice(0, 60), q: Math.max(0, Math.round(+r.q || 0)), a: r.a == null ? null : Math.round(+r.a), d: isIso(r.d) ? r.d : '', b: String(r.b || '').slice(0, 30), n: String(r.n || '').slice(0, 80) })).filter(r => r.s && r.q > 0);
    await PB.put('stock', JSON.stringify({ at: new Date().toISOString(), src: String(b.src || '').slice(0, 120), rows, by: w.name }));
    if (ctx) ctx.waitUntil(runSync(env, 'Stock-Liste hochgeladen')); return J({ ok: true, n: rows.length });
  }
  if (path === '/api/kpis' && req.method === 'PUT'){
    if (!w.admin && w.perms.daten !== E) return J({ error: 'keine Berechtigung' }, 403);
    let b; try { b = await req.json(); } catch(e){ return J({ error: 'json' }, 400); }
    const f = await kvj(PB, 'feeds', {}); Object.entries(b.feeds || {}).forEach(([app, kp]) => { if (!APPS.includes(app)) return; f[app] = { at: new Date().toISOString(), kpis: (kp || []).slice(0, 12).map(k => ({ label: String(k.label || '').slice(0, 60), value: String(k.value ?? '').slice(0, 40), hint: String(k.hint || '').slice(0, 80) })), src: 'Upload ' + (b.src || '') }; });
    await PB.put('feeds', JSON.stringify(f)); return J({ ok: true });
  }
  if (path === '/api/agents' && req.method === 'GET'){
    if (!w.admin && w.perms.daten === N) return J({ error: 'keine Berechtigung' }, 403);
    return J({ agents: AGENTS, cfg: Object.assign({}, AGT_DEF, await kvj(PB, 'agents', {})), last: await kvj(PB, 'agents:last', {}), cron: !!env.HUB_KEY });
  }
  if (path === '/api/agents' && req.method === 'PUT'){
    if (!w.admin) return J({ error: 'nur Admin' }, 403);
    let b; try { b = await req.json(); } catch(e){ return J({ error: 'json' }, 400); }
    const c = { on: Object.fromEntries(Object.keys(AGENTS).map(k => [k, !!(b.on && b.on[k])])), mailFlowUrl: /^https:\/\/\S+$/.test(b.mailFlowUrl || '') ? b.mailFlowUrl : '', to: Object.fromEntries(Object.keys(AGENTS).map(k => [k, String((b.to || {})[k] || '').slice(0, 300)])), dotmTop: Math.max(1, Math.min(30, parseInt(b.dotmTop, 10) || 8)), dotmCreate: !!b.dotmCreate, weekly: b.weekly !== false };
    await PB.put('agents', JSON.stringify(c)); return J({ ok: true, cfg: c });
  }
  if (path.startsWith('/api/agents/run') && req.method === 'POST'){
    if (!w.admin) return J({ error: 'nur Admin' }, 403);
    const a = url.searchParams.get('agent'), dry = url.searchParams.get('dry') === '1';
    if (!a) return J({ results: await runAgents(env, { dry, force: !dry }) });
    return J(await runAgent(env, a, { dry, force: !dry }));
  }
  if (path === '/api/sync' && req.method === 'POST'){ if (!w.admin && w.perms.daten !== E) return J({ error: 'keine Berechtigung' }, 403); return J(await runSync(env, 'manuell (' + w.name + ')')); }
  return J({ error: 'not found' }, 404);
}

export default {
  async fetch(req, env, ctx){
    const url = new URL(req.url), p = url.pathname;
    if (p === '/strategie') return Response.redirect(url.origin + '/strategie/', 301);
    if (p.startsWith('/strategie/api/')) return stApi(req, env, p.slice('/strategie'.length), ctx);
    if (p.startsWith('/api/')) return portalApi(req, env, p, ctx);
    const res = await env.ASSETS.fetch(req);
    const h = new Headers(res.headers); h.set('cache-control', 'no-store'); h.set('x-robots-tag', 'noindex, nofollow'); h.set('x-content-type-options', 'nosniff'); h.set('referrer-policy', 'same-origin');
    return new Response(res.body, { status: res.status, headers: h });
  }
};
