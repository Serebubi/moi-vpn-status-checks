import argparse
import asyncio
import base64
import html
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

try:
    from .monitor_history import record_run, read_incidents
except ImportError:
    from monitor_history import record_run, read_incidents


COMPONENTS = {
    "website": "Сайт подключения",
    "certificate": "Сертификат сайта",
    "cabinet": "Личный кабинет",
    "telegram_bot": "Ответ Telegram-бота",
    "subscription": "Загрузка подписки",
    "vpn_egress": "Выход в интернет через VPN",
}
STATUSES = {"operational": "Работает", "incident": "Проверка завершилась ошибкой", "unknown": "Нет данных"}
TIMEOUT = 10
PROFILE_LIMIT = 1024 * 1024
PROTOCOLS = {"vless", "vmess", "shadowsocks", "trojan", "hysteria"}
EMAIL = re.compile(r"[A-Za-z0-9._+%-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SHARE_LINK = re.compile(r"^(vless|vmess|ss|trojan|hysteria2?|hy2)://\S+", re.IGNORECASE | re.MULTILINE)
MOSCOW = timezone(timedelta(hours=3))


class CheckFailed(Exception):
    """A failed check with a fixed reason code that is safe to print in public logs."""


def failure_reason(error):
    # Never include str(error): it can contain credentials, URL paths, or raw payloads.
    if isinstance(error, CheckFailed):
        return str(error)
    if isinstance(error, HTTPError):
        return f"http_{error.code}"
    if isinstance(error, URLError) and isinstance(error.reason, BaseException):
        return type(error.reason).__name__
    return type(error).__name__


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def is_https(url):
    if not url or not url.startswith("https://") or any(c.isspace() for c in url):
        return False
    parts = urlsplit(url)
    return bool(parts.hostname and parts.username is None and not parts.fragment)


def is_temporary_site_host(hostname):
    if not hostname:
        return True
    normalized = hostname.rstrip(".").lower()
    if normalized == "sslip.io" or normalized.endswith(".sslip.io"):
        return True
    try:
        ipaddress.ip_address(normalized)
        return True
    except ValueError:
        return False


def is_public_site_url(url):
    if not is_https(url):
        return False
    parts = urlsplit(url)
    return not is_temporary_site_host(parts.hostname)


def website_ok(opener, url):
    if not is_public_site_url(url):
        return False
    with opener.open(url, timeout=TIMEOUT) as reply:
        if reply.status != 200 or reply.headers.get_content_type() != "text/html":
            return False
        body = reply.read(131_072)
        return b'id="main"' in body and b'id="help"' in body


def cabinet_ok(opener, url):
    if not is_public_site_url(url):
        return False
    with opener.open(url, timeout=TIMEOUT) as reply:
        if reply.status != 200 or reply.headers.get_content_type() != "text/html":
            return False
        body = reply.read(131_072)
    # A fallback HTML page in place of the entry bundle also gives a blank screen.
    entry = re.search(rb'<script\b[^>]*\bsrc="(/assets/[\w.-]+\.js)"', body)
    if b'id="root"' not in body or not entry:
        return False
    asset = urlsplit(url)._replace(path=entry[1].decode("ascii"), query="", fragment="").geturl()
    with opener.open(asset, timeout=TIMEOUT) as reply:
        return (reply.status == 200 and reply.headers.get_content_type() in
                {"text/javascript", "application/javascript"} and bool(reply.read(32).strip()))


def certificate_ok(url, now):
    if not is_public_site_url(url):
        return False
    parts = urlsplit(url)
    with socket.create_connection((parts.hostname, parts.port or 443), timeout=TIMEOUT) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=parts.hostname) as tls:
            expires = datetime.strptime(tls.getpeercert()["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return expires > now + timedelta(days=14)


def apk_ok(opener, url):
    if not is_public_site_url(url):
        return False
    request = Request(url, headers={"Range": "bytes=0-3"})
    with opener.open(request, timeout=TIMEOUT) as reply:
        return (
            reply.status in (200, 206)
            and reply.headers.get_content_type() == "application/vnd.android.package-archive"
            and reply.read(4) == b"PK\x03\x04"
        )


def contains_profile(text):
    if SHARE_LINK.search(text):
        return True
    if not text.startswith(("{", "[")):
        try:
            encoded = "".join(text.split()).encode("ascii")
            decoded = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
            text = decoded.decode("utf-8-sig").strip()
        except (ValueError, UnicodeError):
            return False
        if SHARE_LINK.search(text):
            return True
    try:
        profiles = json.loads(text)
    except (ValueError, RecursionError):
        return False
    for profile in profiles if isinstance(profiles, list) else [profiles]:
        outbounds = profile.get("outbounds") if isinstance(profile, dict) else None
        if isinstance(outbounds, list) and any(
            isinstance(node, dict) and isinstance(node.get("protocol"), str)
            and node["protocol"].lower() in PROTOCOLS and isinstance(node.get("settings"), dict)
            and bool(node["settings"]) for node in outbounds
        ):
            return True
    return False


def subscription_url(values):
    """Keep the private path from the secret, but follow the current subscription host."""
    url = values.get("VPN_MONITOR_SUBSCRIPTION_URL", "").strip()
    host = values.get("VPN_MONITOR_SUBSCRIPTION_HOST", "").strip()
    if url and host:
        if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            raise CheckFailed("bad_subscription_host")
        url = urlsplit(url)._replace(netloc=host).geturl()
    return url


def fetch_subscription(opener, url, now, user_agent):
    if not is_https(url):
        raise CheckFailed("bad_url")
    request = Request(url, headers={"User-Agent": user_agent, "Cache-Control": "no-cache"})
    with opener.open(request, timeout=TIMEOUT) as reply:
        if reply.status != 200:
            raise CheckFailed(f"http_{reply.status}")
        access = reply.headers.get("subscription-userinfo", "")
        for field in access.split(";"):
            name, _, value = field.strip().partition("=")
            if name.lower() == "expire" and value.strip().isdigit() and 0 < int(value) <= now:
                raise CheckFailed("subscription_expired")
        body = reply.read(PROFILE_LIMIT + 1)
    if len(body) > PROFILE_LIMIT:
        raise CheckFailed("profile_too_large")
    return body.decode("utf-8-sig").strip()


def subscription_ok(opener, url, now, user_agent="MoiVPN-Android/status-probe"):
    if not contains_profile(fetch_subscription(opener, url, now, user_agent)):
        raise CheckFailed("no_vpn_profile_in_reply")
    return True


def egress_ip(proxy, url):
    parts = urlsplit(proxy)
    if (parts.scheme != "socks5h" or parts.hostname not in {"127.0.0.1", "::1"} or not parts.port
            or parts.username is not None or parts.path or parts.query or parts.fragment or not is_https(url)):
        raise CheckFailed("bad_probe_settings")
    # An explicit no-proxy argument defeats NO_PROXY. Disable .curlrc before loading any options.
    environment = {key: value for key, value in os.environ.items() if not key.startswith("VPN_MONITOR_")}
    result = subprocess.run([
        "curl", "--disable", "--proxy", proxy, "--noproxy", "", "--proto", "=https",
        "--fail", "--silent", "--max-time", str(TIMEOUT), "--max-filesize", "1024", "--", url,
    ], capture_output=True, timeout=TIMEOUT + 2, check=False, env=environment)
    if result.returncode:
        raise CheckFailed(f"curl_exit_{result.returncode}")
    if len(result.stdout) > 1024:
        raise CheckFailed("probe_reply_too_large")
    payload = json.loads(result.stdout)
    if not isinstance(payload, dict):
        raise CheckFailed("bad_probe_reply")
    return ipaddress.ip_address(payload.get("ip", ""))


def egress_ok(proxies, url, expected_ips):
    """Every comma-separated proxy must leave through one of the comma-separated addresses."""
    expected = {ipaddress.ip_address(item.strip()) for item in expected_ips.split(",") if item.strip()}
    addresses = [item.strip() for item in proxies.split(",") if item.strip()]
    if not expected or not addresses:
        raise CheckFailed("bad_probe_settings")

    def probe(proxy):
        try:
            return None if egress_ip(proxy, url) in expected else "unexpected_egress_ip"
        except Exception as error:
            return failure_reason(error)

    with ThreadPoolExecutor(max_workers=8) as pool:
        failures = [reason for reason in pool.map(probe, addresses) if reason]
    if failures:
        raise CheckFailed(f"{len(failures)}_of_{len(addresses)}_routes_failed: " + ", ".join(sorted(set(failures))))
    return True


async def telegram_ok(session, api_id, api_hash, username, expected_text):
    from telethon import TelegramClient

    if not re.fullmatch(r"[A-Za-z0-9_]{5,32}", username) or not Path(session).is_file():
        raise CheckFailed("bad_bot_settings")
    logger = logging.getLogger("vpn_monitor.telegram")
    logger.setLevel(logging.CRITICAL + 1)
    client = TelegramClient(session, int(api_id), api_hash, connection_retries=0, request_retries=0,
                            auto_reconnect=False, base_logger=logger)
    try:
        async with asyncio.timeout(20):
            await client.connect()
            if not await client.is_user_authorized():
                raise CheckFailed("telegram_session_not_authorized")
            bot = await client.get_entity(username)
            if not getattr(bot, "bot", False):
                raise CheckFailed("not_a_bot")
            async with client.conversation(bot, timeout=TIMEOUT) as conversation:
                sent = await conversation.send_message("/help")
                reply = await conversation.get_response(sent)
                if reply is None or reply.sender_id != bot.id or not reply.raw_text:
                    raise CheckFailed("empty_bot_reply")
                if expected_text not in reply.raw_text:
                    raise CheckFailed("expected_text_missing")
                return True
    finally:
        try:
            async with asyncio.timeout(5):
                await client.disconnect()
        except (Exception, asyncio.CancelledError):
            pass


def configured_checks(values, now):
    opener = build_opener(ProxyHandler({}), NoRedirect())
    checks = {}
    website = values.get("VPN_MONITOR_SITE_URL", "").rstrip("/")
    if website:
        checks["website"] = lambda: website_ok(opener, website + "/")
        checks["certificate"] = lambda: certificate_ok(website, now)
    cabinet = values.get("VPN_MONITOR_CABINET_URL", "").rstrip("/")
    if cabinet:
        checks["cabinet"] = lambda: cabinet_ok(opener, cabinet + "/")
    if values.get("VPN_MONITOR_SUBSCRIPTION_URL", ""):
        agent = values.get("VPN_MONITOR_SUBSCRIPTION_USER_AGENT", "MoiVPN-Android/status-probe")
        checks["subscription"] = lambda: subscription_ok(opener, subscription_url(values), now.timestamp(), agent)
    telegram = [values.get(f"VPN_MONITOR_TELEGRAM_{key}", "") for key in ("SESSION", "API_ID", "API_HASH", "BOT")]
    if all(telegram):
        expected_text = (
            values.get("VPN_MONITOR_TELEGRAM_EXPECTED_TEXT", "").strip()
            or values.get("VPN_MONITOR_SUPPORT_EMAIL", "").strip()
        )
        checks["telegram_bot"] = lambda: asyncio.run(telegram_ok(*telegram, expected_text))
    egress = [values.get(f"VPN_MONITOR_{key}", "") for key in ("VPN_PROXY", "EGRESS_PROBE_URL", "EGRESS_IP")]
    if all(egress):
        checks["vpn_egress"] = lambda: egress_ok(*egress)
    return checks


def utc_stamp(time):
    return time.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def previous_success(previous, name, now):
    try:
        value = previous["components"][name]["last_success_at"]
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return utc_stamp(parsed) if parsed <= now else None
    except (KeyError, TypeError, ValueError):
        return None


def snapshot(checks, previous, now, *, measure_latency=False, reasons=None):
    stamped = utc_stamp(now)
    components = {}
    for name in COMPONENTS:
        check = checks.get(name)
        status = "unknown"
        started = time.monotonic()
        if check is not None:
            try:
                status = "operational" if check() else "incident"
            except (Exception, asyncio.CancelledError) as error:
                status = "incident"
                if reasons is not None:
                    reasons[name] = failure_reason(error)
        components[name] = {
            "status": status,
            "checked_at": stamped if check is not None else None,
            "last_success_at": stamped if status == "operational" else previous_success(previous, name, now),
        }
        if measure_latency:
            components[name]["latency_ms"] = round((time.monotonic() - started) * 1000, 1) if check else None
    return {"checked_at": stamped, "components": components}


def status_page(report, support_email):
    def timestamp(value):
        if value is None:
            return "Нет данных"
        local = datetime.fromisoformat(value).astimezone(MOSCOW).strftime("%d.%m.%Y в %H:%M МСК")
        return f'<time datetime="{html.escape(value)}">{local}</time>'

    rows = []
    for key, title in COMPONENTS.items():
        state = report["components"][key]
        rows.append(f'<tr><th scope="row">{title}</th><td>{STATUSES[state["status"]]}</td>'
                    f'<td>{timestamp(state["last_success_at"])}</td></tr>')
    support = ""
    if EMAIL.fullmatch(support_email):
        address = html.escape(support_email)
        support = f'<p>Поддержка по email <a href="mailto:{address.replace("%", "%25")}">{address}</a></p>'
    incidents = []
    for item in report.get("incidents", []):
        title = COMPONENTS.get(item.get("component"))
        if title:
            end = timestamp(item.get("ended_at")) if item.get("ended_at") else "продолжается"
            incidents.append(f'<li>{html.escape(title)}: {timestamp(item["started_at"])} — {end}</li>')
    history = '<h2>История инцидентов</h2><ul>' + ''.join(incidents) + '</ul>' if incidents else '<h2>История инцидентов</h2><p>Записанных инцидентов нет.</p>'
    return f'''<!doctype html>
<html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Статус «Мой VPN»</title>
<style>
body{{font:1rem/1.5 system-ui,sans-serif;margin:2rem auto;padding:0 1rem;max-width:48rem}}
.checks{{overflow:auto}}table{{border-collapse:collapse;width:100%}}
th,td{{border-bottom:1px solid #888;text-align:left;padding:.55rem}}td time{{white-space:nowrap}}
</style>
<main>
<h1>Статус «Мой VPN»</h1>
<p>Последний запуск проверки {timestamp(report["checked_at"])}.</p>
<p>Плановое обновление каждые 5 минут. Данные старше 15 минут считаются устаревшими.</p>
<p id="stale" role="status" hidden>Данные устарели: текущая доступность неизвестна.</p>
<div class="checks" tabindex="0" role="region" aria-label="Состояние компонентов">
<table><thead><tr><th scope="col">Компонент</th><th scope="col">Состояние</th>
<th scope="col">Последняя успешная проверка</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
</div>{history}{support}
</main><script>
const checkedAt = Date.parse({json.dumps(report["checked_at"])});
function checkStale() {{
  const stale = !Number.isFinite(checkedAt) || Date.now() - checkedAt > 15 * 60 * 1000;
  document.getElementById('stale').hidden = !stale;
  document.querySelector('.checks').hidden = stale;
}}
checkStale(); setInterval(checkStale, 60000);
</script></html>
'''


def atomic_write(path, body):
    stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(body)
        temporary.chmod(0o644)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def publish(output, report, support_email):
    output.mkdir(parents=True, exist_ok=True)
    atomic_write(output / "index.html", status_page(report, support_email))
    atomic_write(output / "status.json", json.dumps(report, ensure_ascii=False, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description="Publish external VPN component status")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--history", type=Path, help="SQLite history outside the public output directory")
    args = parser.parse_args()
    if args.history is None:
        args.history = args.output.resolve().parent / "vpn-monitor-history.sqlite3"
    if args.history.resolve().is_relative_to(args.output.resolve()):
        parser.error("History must be outside the public output directory")
    try:
        previous = json.loads((args.output / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        previous = {}
    now = datetime.now(timezone.utc)
    report = snapshot(configured_checks(os.environ, now), previous, now, measure_latency=True)
    record_run(args.history, report)
    for state in report["components"].values():
        state.pop("latency_ms", None)
    report["incidents"] = read_incidents(args.history)
    publish(args.output, report, os.environ.get("VPN_MONITOR_SUPPORT_EMAIL", ""))


if __name__ == "__main__":
    main()
