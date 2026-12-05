const COMPONENTS = Object.freeze({
  website:'Сайт подключения', certificate:'Сертификат сайта', android_apk:'Скачивание Android APK',
  telegram_bot:'Ответ Telegram-бота', subscription:'Загрузка подписки',
  vpn_egress:'Выход в интернет через VPN', monitor:'Внешний мониторинг'
});
const PROBES = Object.keys(COMPONENTS).filter(key => key !== 'monitor');
const JSON_HEADERS = {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};

function json(value, status = 200) {
  return new Response(JSON.stringify(value), {status, headers:JSON_HEADERS});
}

async function authorized(request, secret) {
  if (typeof secret !== 'string' || secret.length < 32) return false;
  const given = request.headers.get('Authorization') || '';
  const encode = value => new TextEncoder().encode(value);
  const [left, right] = await Promise.all([
    crypto.subtle.digest('SHA-256', encode(given)),
    crypto.subtle.digest('SHA-256', encode('Bearer ' + secret))
  ]);
  const a = new Uint8Array(left), b = new Uint8Array(right);
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
}

function validateReport(payload, now) {
  if (!payload || typeof payload !== 'object' || !/^[A-Za-z0-9_-]{1,100}$/.test(payload.run_id || '')) return null;
  if (typeof payload.checked_at !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(payload.checked_at)) return null;
  const checked = Date.parse(payload.checked_at) / 1000;
  if (!Number.isInteger(checked) || checked > now + 60 || checked < now - 90 * 86400) return null;
  if (!payload.components || typeof payload.components !== 'object' || Object.keys(payload.components).length !== PROBES.length) return null;
  const rows = [];
  for (const name of PROBES) {
    const item = payload.components[name];
    if (!item || !['operational','incident','unknown'].includes(item.status)) return null;
    if (item.status === 'unknown' && item.latency_ms !== null) return null;
    if (item.status !== 'unknown' && (!Number.isFinite(item.latency_ms) || item.latency_ms < 0 || item.latency_ms > 180000)) return null;
    rows.push({component:name, run_id:payload.run_id, checked_at:checked, status:item.status, latency_ms:item.latency_ms});
  }
  return rows;
}

async function insertMeasurements(db, rows) {
  const statements = rows.map(item => db.prepare('INSERT OR IGNORE INTO measurements(component,run_id,checked_at,status,latency_ms) VALUES (?,?,?,?,?)')
    .bind(item.component,item.run_id,item.checked_at,item.status,item.latency_ms));
  await db.batch(statements);
  // A retry may not silently reuse its ID for different measurements.
  for (const row of rows) {
    const saved = await db.prepare('SELECT checked_at,status,latency_ms FROM measurements WHERE component=? AND run_id=?')
      .bind(row.component,row.run_id).first();
    if (!saved || saved.checked_at !== row.checked_at || saved.status !== row.status || saved.latency_ms !== row.latency_ms) return false;
  }
  return true;
}

async function publicStatus(db, now) {
  const [latest, incidents] = await Promise.all([
    db.prepare('SELECT component,checked_at,status,last_success_at FROM latest').all(),
    db.prepare('SELECT component,started_at,ended_at FROM incidents ORDER BY started_at DESC LIMIT 100').all()
  ]);
  const current = Object.fromEntries(latest.results.map(row => [row.component,row]));
  const components = {};
  for (const [name, title] of Object.entries(COMPONENTS)) {
    const row = current[name];
    components[name] = {title, status:!row ? 'unknown' : now-row.checked_at > 900 ? 'stale' : row.status,
                        source_status:row?.status ?? 'unknown',
                        checked_at:row?.checked_at ?? null, last_success_at:row?.last_success_at ?? null};
  }
  return {components, incidents:incidents.results.map(row => ({component:row.component,
    started_at:row.started_at, ended_at:row.ended_at})), generated_at:now};
}

async function statistics(db, period, now) {
  const seconds = {'24h':86400,'7d':604800,'30d':2592000}[period];
  if (!seconds) return null;
  const from = now - seconds;
  const [groups, percentile, incidents, starts, notificationResults] = await Promise.all([
    db.prepare(`SELECT component, status, count(*) AS count,
      count(DISTINCT CAST(checked_at/300 AS INTEGER)) AS slots FROM measurements
      WHERE checked_at>=? AND checked_at<=? GROUP BY component,status`).bind(from,now).all(),
    db.prepare(`WITH ranked AS (SELECT component,latency_ms,
      row_number() OVER (PARTITION BY component ORDER BY latency_ms) AS n,
      count(*) OVER (PARTITION BY component) AS total
      FROM measurements WHERE checked_at>=? AND checked_at<=? AND latency_ms IS NOT NULL)
      SELECT component,latency_ms FROM ranked WHERE n=CAST((total*95+99)/100 AS INTEGER)`).bind(from,now).all(),
    db.prepare(`SELECT component,started_at,ended_at FROM incidents
      WHERE started_at<=? AND (ended_at IS NULL OR ended_at>=?)`).bind(now,from).all(),
    db.prepare('SELECT component,min(checked_at) AS started_at FROM measurements GROUP BY component').all(),
    db.prepare('SELECT status,count(*) AS count FROM notifications GROUP BY status').all()
  ]);
  const output = {};
  for (const name of PROBES) output[name] = {success:0, failures:0, unconfigured:0, observed_slots:0,
    expected_slots:Math.ceil(seconds/300), p95_ms:null, incident_seconds:0, started_at:null};
  for (const row of groups.results) {
    const item = output[row.component]; if (!item) continue;
    if (row.status === 'operational') item.success += row.count;
    if (row.status === 'incident') item.failures += row.count;
    if (row.status === 'unknown') item.unconfigured += row.count;
  }
  // Distinct slots across statuses prevent repeated manual runs from inflating coverage.
  const slots = await db.prepare(`SELECT component,count(DISTINCT CAST(checked_at/300 AS INTEGER)) AS n
    FROM measurements WHERE checked_at>=? AND checked_at<=? AND status!='unknown' GROUP BY component`).bind(from,now).all();
  for (const row of slots.results) if (output[row.component]) output[row.component].observed_slots = row.n;
  for (const row of percentile.results) if (output[row.component]) output[row.component].p95_ms = row.latency_ms;
  for (const row of starts.results) if (output[row.component]) output[row.component].started_at = row.started_at;
  for (const row of incidents.results) if (output[row.component])
    output[row.component].incident_seconds += Math.max(0, Math.min(now,row.ended_at ?? now) - Math.max(from,row.started_at));
  return {period, from, to:now, components:output,
          notification_results:Object.fromEntries(notificationResults.results.map(row => [row.status,row.count]))};
}

async function notifyPending(env) {
  if (!env.TEAM_BOT_TOKEN || !env.TEAM_CHAT_ID) return;
  await env.DB.prepare("UPDATE notifications SET status='uncertain' WHERE status='sending' AND claimed_at<?")
    .bind(Math.floor(Date.now()/1000)-60).run();
  await env.DB.prepare("UPDATE notifications SET status='expired' WHERE status='pending' AND created_at<?")
    .bind(Math.floor(Date.now()/1000)-900).run();
  await env.DB.prepare(`UPDATE notifications AS recovery SET status='cancelled'
    WHERE recovery.kind='recovery' AND recovery.status='pending' AND EXISTS (
      SELECT 1 FROM notifications opening WHERE opening.component=recovery.component
      AND opening.incident_started_at=recovery.incident_started_at AND opening.kind='open'
      AND opening.status IN ('failed','uncertain','expired'))`).run();
  const pending = await env.DB.prepare(`SELECT n.id,n.component,n.kind FROM notifications n
    WHERE n.status='pending' AND (n.kind='open' OR EXISTS (
      SELECT 1 FROM notifications opening WHERE opening.component=n.component
      AND opening.incident_started_at=n.incident_started_at AND opening.kind='open' AND opening.status='sent'))
    ORDER BY n.id LIMIT 3`).all();
  for (const item of pending.results) {
    const claimed = await env.DB.prepare("UPDATE notifications SET status='sending',claimed_at=? WHERE id=? AND status='pending' RETURNING id")
      .bind(Math.floor(Date.now()/1000),item.id).first();
    if (!claimed) continue;
    let status = 'uncertain';
    try {
      const message = (item.kind === 'open' ? 'Сбой: ' : 'Восстановлено: ') + (COMPONENTS[item.component] || 'сервис');
      const response = await fetch('https://api.telegram.org/bot' + env.TEAM_BOT_TOKEN + '/sendMessage', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({chat_id:env.TEAM_CHAT_ID, text:message}), signal:AbortSignal.timeout(8000)
      });
      const result = response.ok ? await response.json() : null;
      status = result?.ok === true ? 'sent' : 'failed';
    } catch (_) { /* Delivery is ambiguous: do not send a duplicate automatically. */ }
    await env.DB.prepare("UPDATE notifications SET status=? WHERE id=? AND status='sending'").bind(status,item.id).run();
  }
}

const ICON = atob('iVBORw0KGgoAAAANSUhEUgAAACgAAAAoCAIAAAADnC86AAAE5klEQVR42u2X32tcVRDHZ+acc+/dH9luzG7SpC1Jf6ZgW+qDoBRfBC2iQh9EEKlvFqGv/gAV8cHWZx8KrWDfxH+gKkhBqWgRKQra0thm+yPbNrvZJLv5sXt/nDPjw01jpUlsomAfMo+XO+cz35k5c+cCrNu6rdtDZYiIiKtz+Zc8Ebn3CZFSShERADCzc47Z/Zfge5GZTC6XL+TyhcDPaOMppRAJQRyzCEdhWLl60d2H12tDiojn+d2P9Ba7S7lsXmkDIswujUVEhFkpbYwXdjqO3f25WTU4RfZu3FIqbTTGY2dZ2LkEEUmpu5EtvElEjcadJc/Rq81tb9/mgU1DxhjnnE1ipbWH2jobR2En7MRRFMWRsENEpZRSenammQaxlhqnVGP8waFdxe6SsBMRpTQgzM/NNJuTrVaz3ZkXl/yXXZ1Sc7nC9p2P+n7G2phIaa2bren6nbFmqymc/HWWyoDJgfLQWbBz4kIRXgs4pXZ1FXcO71WkrHOe8aI4qo6NNhp1EAcAaArY9xQMPCPFPZAfBLMBlRISqv/CZ58XjgEQQFZXYxHJZvM7d+0lUtZZz/Ob05PXKpfjOAQAzG7G4SMy9Ips2AEKQEAcoIBwgjkjrUvCMaBK43twMAKI1mbbjj2kyDnrGb9Wu3Xj2hURhwC4+yjse1e6BiQBSBJwBg2gAmFAZYBBKl+sIGllxTi4dTibzSZJ7Hl+rXbremUEQNDvxgOnZeiQxICdCDwftKH2BE78Rq3fYe42IFsbSeMCACwpd1lwWtpSub9U6kvi2Pf8ZnPyxrU/EASyA/jsGe5+DNsh6EACn2rn6fJJe+cstG+7B+5qvVxptTYDmwadtaRUnMSVymURxkwJD37J3fuxHUoQYDSpfnjHjnzGAF0Aj3cV9ndlNxkliMdv1aeSeImmWgG8KDfj5+Ik8v2gcvNKHIWIhAdOc89+nA8hG2DjAp17zTYvlbU5Wu55tdS1I/CBEAgvzbffu5msQF0aLCJEqlTud2y1MTOzzYnaOALA8BEYehHmI/EDavxK3zxnw4kXisVPNpe3ZT0AScQBo1F0qjYVsWgiXhzd8k/XaeHiFopBkHE2MSoYH6+KOMz2w74POXRoNIZ1/PYlG068Xi6dGupFkY7jjKcNc8Pa8dh91ZpDIiJi5tXVuFTuV0ojYhS2W61pBIDdb0hXH7QTMUb//GYyO3qoWPx0sOyEmShj9I/Tsyfq0+dac1PMESKIxNauornSnESdzvj4GCHNzc24JEKTh62HMWHwDY2ft5XPB/zg5JZeQXSInlEf3Kx9NFaThZwRoYiIUoqUQgBmtvcFsbTianX0bzO1/2koDEoUo+/jyAkRfqvc3Zf3o8T6vnn/+vixap0QCFBElKLEWiJChCSOl1NMK25RCKQAALa/DBmCbEDhjK1+3a/V4VLBOecb/d307LFqXSOKgBMBQsec+lvn1jC57rahWACA8LaMnkFQVP/JxVMHe4o9gYkdE8jx6gQACCy8TkTO8cLiJ7DmkXk3ivNvp+cwAAA+mfEtCyka6cTfz7YRgGXxRkBaXRFBQFke/mAbCFJabAcCwk9053WgAenqXBgyEy6AU166X6ZpWN3kWkoy3/vN+rg2VahPKa0vtkMAWJwNzrk0yYvjQh7Gf4A1+ChccBQQfhhFrdu6/T/2JwHFqfzwhaJRAAAAAElFTkSuQmCC');
const PAGE = `<!doctype html>
<html lang="ru">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Статус «Связь»</title>
<link rel="icon" href="/brand-icon.png">
<style>
:root { color-scheme: dark; font: 16px/1.55 "Segoe UI", sans-serif; color: #fefdfe; background:#0b0c10; }
body { max-width: 760px; margin: 2rem auto; padding: 0 1rem; }
header { display: flex; align-items: center; gap: .75rem; }
header img { border-radius: 8px; }
h1 { font-size: 2rem; line-height: 1.1; margin: 0; }
p { color: #b4b8c6; }
.table { overflow-x: auto; }
.table:focus-visible { outline: 2px solid #8cb6ff; outline-offset: 4px; }
table { border-collapse: collapse; width: 100%; background:#15171e; }
td, th { padding: .75rem .55rem; text-align: left; border-bottom: 1px solid #32343d; }
th { color: #fefdfe; }
</style>
<main>
  <header><img src="/brand-icon.png" width="40" height="40" alt=""><h1>Статус «Связь»</h1></header>
  <p>Проверки выполняются примерно каждые пять минут.</p>
  <p id="message" role="status">Загрузка…</p>
  <div class="table" role="region" aria-label="Состояние сервисов" tabindex="0">
    <table><thead><tr><th>Сервис</th><th>Состояние</th><th>Проверено</th><th>Последний успех</th></tr></thead><tbody id="services"></tbody></table>
  </div>
  <h2>История инцидентов</h2><div id="incidents"></div>
</main>
<script src="/status.js" defer></script>
</html>`;
const SCRIPT = `const d=x=>x?new Intl.DateTimeFormat('ru-RU',{timeZone:'Europe/Moscow',dateStyle:'short',timeStyle:'short'}).format(new Date(x*1000))+' МСК':'Нет данных';
const labels={operational:'Работает',incident:'Сбой',unknown:'Нет настройки или данных',stale:'Данные устарели'};
const t=(tag,value)=>{const n=document.createElement(tag);n.textContent=value;return n};
async function refresh(){try{const r=await fetch('/status.json',{cache:'no-store'});if(!r.ok)throw Error();const data=await r.json();const body=document.getElementById('services');body.replaceChildren();for(const c of Object.values(data.components)){const row=document.createElement('tr');row.append(t('th',c.title),t('td',(labels[c.status]||'Нет данных')+(c.status==='stale'&&c.source_status==='unknown'?' · проверка не настроена':'')),t('td',d(c.checked_at)),t('td',d(c.last_success_at)));body.append(row)}const root=document.getElementById('incidents');root.replaceChildren();if(!data.incidents.length)root.append(t('p','Инцидентов в сохранённой истории нет.'));for(const i of data.incidents){const name=data.components[i.component]?.title||'Сервис';root.append(t('p',name+' · '+d(i.started_at)+' — '+(i.ended_at?d(i.ended_at):'продолжается')))}document.getElementById('message').textContent='Обновлено '+d(data.generated_at)}catch(e){document.getElementById('message').textContent='Данные недоступны. Состояние сервисов неизвестно.'}}refresh();setInterval(refresh,60000);`;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url), now = Math.floor(Date.now()/1000);
    try {
      if (url.pathname === '/' && request.method === 'GET') return new Response(PAGE,{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",'X-Content-Type-Options':'nosniff'}});
      if (url.pathname === '/brand-icon.png' && request.method === 'GET') {
        return new Response(Uint8Array.from(ICON, (byte) => byte.charCodeAt(0)), {
          headers: { 'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=3600' },
        });
      }
      if (url.pathname === '/status.js' && request.method === 'GET') return new Response(SCRIPT,{headers:{'Content-Type':'application/javascript; charset=utf-8','Cache-Control':'no-store'}});
      if (url.pathname === '/status.json' && request.method === 'GET') return json(await publicStatus(env.DB,now));
      if (url.pathname === '/admin/stats' && request.method === 'GET') {
        if (!await authorized(request,env.STATUS_READ_TOKEN)) return json({error:'unauthorized'},401);
        const result = await statistics(env.DB,url.searchParams.get('period') || '24h',now);
        return result ? json(result) : json({error:'invalid_period'},400);
      }
      if (url.pathname === '/ingest' && request.method === 'POST') {
        if (!await authorized(request,env.STATUS_INGEST_TOKEN)) return json({error:'unauthorized'},401);
        if (Number(request.headers.get('Content-Length') || 0) > 8192) return json({error:'too_large'},413);
        const raw = await request.text(); if (raw.length > 8192) return json({error:'too_large'},413);
        let payload; try {payload=JSON.parse(raw);} catch (_) {return json({error:'invalid'},400);}
        const rows = validateReport(payload,now); if (!rows) return json({error:'invalid'},400);
        if (!await insertMeasurements(env.DB,rows)) return json({error:'run_conflict'},409);
        ctx.waitUntil(notifyPending(env).catch(() => {}));
        return json({accepted:true});
      }
      return json({error:'not_found'},404);
    } catch (_) { return json({error:'unavailable'},503); }
  },
  async scheduled(_controller, env, ctx) {
    const now = Math.floor(Date.now()/1000);
    const newest = await env.DB.prepare("SELECT max(checked_at) AS last FROM latest WHERE component!='monitor'").first();
    const status = !newest?.last ? 'unknown' : now-newest.last > 900 ? 'incident' : 'operational';
    await insertMeasurements(env.DB,[{component:'monitor',run_id:'watchdog_' + Math.floor(now/300),checked_at:now,status,latency_ms:null}]);
    ctx.waitUntil(notifyPending(env).catch(() => {}));
  }
};
export {validateReport, insertMeasurements, publicStatus, statistics};
