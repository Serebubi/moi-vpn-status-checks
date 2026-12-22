"""Temporary: prints only booleans, counts, fixed words and error class names."""
import asyncio, base64, hashlib, json, os, socket, tempfile, time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener
from external_probe import prepare_session
from monitor_vpn import NoRedirect, contains_profile, failure_reason

env = dict(os.environ)
op = build_opener(ProxyHandler({}), NoRedirect())
url = env['VPN_MONITOR_SUBSCRIPTION_URL'].strip()
parts = urlsplit(url)
new = env.get('VPN_MONITOR_SUBSCRIPTION_HOST', '').strip()
print('sub: sslip', parts.hostname.endswith('.sslip.io'), 'same_as_new', parts.hostname == new,
      'segments', len([p for p in parts.path.split('/') if p]), 'query', bool(parts.query), 'new_set', bool(new))

def outs(text):
    try:
        data = json.loads(text)
    except ValueError:
        return None
    data = data if isinstance(data, list) else [data]
    res = []
    for prof in data:
        for o in prof.get('outbounds', []):
            for key in ('vnext', 'servers'):
                for s in (o.get('settings') or {}).get(key, []) or []:
                    res.append((o['protocol'], s.get('address'), s.get('port')))
            a = (o.get('settings') or {}).get('address')
            if a: res.append((o['protocol'], a, o['settings'].get('port')))
    return len(data), res

def tcp(a, p):
    try:
        with socket.create_connection((a, int(p)), timeout=5): return 'open'
    except Exception as e: return type(e).__name__

for label, host in (('old', parts.hostname), ('new', new)):
    if not host: continue
    for ua in ('MoiVPN-Android/status-probe', 'MoiVPN-Android/0.1.7', 'v2rayNG/1.10.0', 'Happ/3.0.0'):
        for hwid in (False, True):
            h = {'User-Agent': ua}
            if hwid: h['X-HWID'] = 'status-monitor'
            try:
                with op.open(Request(parts._replace(netloc=host).geturl(), headers=h), timeout=10) as r:
                    body = r.read(1048576); info = r.headers.get('subscription-userinfo', '')
                    exp = [x.split('=')[1] for x in info.replace(' ', '').split(';') if x.startswith('expire=')]
                    text = body.decode('utf-8-sig').strip()
                    o = outs(text)
                    print(label, ua.split('/')[0], ua.split('/')[1], 'hwid', hwid, 'http', r.status, 'type', r.headers.get_content_type(),
                          'profile', contains_profile(text), 'expire_ok', [e == '0' or int(e) > time.time() for e in exp],
                          'hwid_flags', [k for k in r.headers if k.lower().startswith('x-hwid')],
                          'json', o and (o[0], len(o[1]), 'zero', sum(a == '0.0.0.0' for _, a, _ in o[1])))
                    if o and hwid and ua.startswith('MoiVPN'):
                        for n, (proto, a, p) in enumerate(dict.fromkeys(o[1])):
                            print('  out', n, proto, p, tcp(a, p))
            except Exception as e:
                print(label, ua.split('/')[0], 'hwid', hwid, failure_reason(e))

prof = outs(env['VPN_MONITOR_XRAY_CONFIG'])
print('xray secret: outs', len(prof[1]))
for proto, a, p in prof[1]:
    print('  out', proto, tcp(a, p), 'is_expected_exit', a == env['VPN_MONITOR_EGRESS_IP'].strip())
try:
    with op.open(Request(env['VPN_MONITOR_EGRESS_PROBE_URL'], headers={'User-Agent': 'curl/8'}), timeout=10) as r:
        print('probe direct: http', r.status, 'has_ip', 'ip' in json.loads(r.read(1024)))
except Exception as e: print('probe direct', failure_reason(e))

async def tg():
    from telethon import TelegramClient
    import logging; logging.disable(logging.CRITICAL)
    with tempfile.TemporaryDirectory() as d:
        prepare_session(env, Path(d))
        c = TelegramClient(env['VPN_MONITOR_TELEGRAM_SESSION'], int(env['VPN_MONITOR_TELEGRAM_API_ID']), env['VPN_MONITOR_TELEGRAM_API_HASH'])
        await c.connect()
        print('tg authorized', await c.is_user_authorized())
        name = env['VPN_MONITOR_TELEGRAM_BOT'].strip()
        print('tg bot is main', name.lower().lstrip('@') == 'supersvyazbot')
        for label, n in (('configured', name), ('main', 'supersvyazBot')):
            try:
                b = await c.get_entity(n)
                msgs = await c.get_messages(b, limit=20)
                print(label, 'bot', b.bot, 'deleted', b.deleted, 'history', len(msgs), 'from_bot', sum(not m.out for m in msgs),
                      'last_from_bot_days', next((round((time.time() - m.date.timestamp()) / 86400, 1) for m in msgs if not m.out), None),
                      'last_help_hit', any('@svyazsupportBot' in (m.raw_text or '') for m in msgs if not m.out))
                async with c.conversation(b, timeout=25) as conv:
                    for cmd in ('/help',):
                        t = time.time(); s = await conv.send_message(cmd)
                        try:
                            r = await conv.get_response(s)
                            btn = [x.url or '' for row in (r.buttons or []) for x in row]
                            print(label, cmd, 'reply after', round(time.time() - t, 1), 'len', len(r.raw_text or ''),
                                  'expected_in_text', '@svyazsupportBot' in (r.raw_text or ''), 'support_button', any('svyazsupportbot' in u.lower() for u in btn))
                        except Exception as e: print(label, cmd, type(e).__name__)
            except Exception as e: print(label, type(e).__name__)
        await c.disconnect()
asyncio.run(asyncio.wait_for(tg(), 100))
