"""Run external probes once and send only their measurements to the status service."""
import base64
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

try:
    from .monitor_vpn import CheckFailed, NoRedirect, configured_checks, is_https, is_public_site_url, snapshot
except ImportError:
    from monitor_vpn import CheckFailed, NoRedirect, configured_checks, is_https, is_public_site_url, snapshot


def prepare_session(env, directory):
    encoded = env.get('VPN_MONITOR_TELEGRAM_SESSION_BASE64', '')
    if not encoded:
        return
    path = directory / 'telegram.session'
    decoded = base64.b64decode(encoded, validate=True)
    if len(decoded) > 2_000_000 or not decoded.startswith(b'SQLite format 3\0'):
        raise ValueError('Invalid Telegram session')
    path.write_bytes(decoded)
    path.chmod(0o600)
    env['VPN_MONITOR_TELEGRAM_SESSION'] = str(path)


def start_vpn(env, directory):
    profile = env.get('VPN_MONITOR_XRAY_CONFIG', '')
    if not profile:
        env.pop('VPN_MONITOR_VPN_PROXY', None)
        return None
    if len(profile) > 200_000:
        raise ValueError('Invalid VPN configuration')
    parsed = json.loads(profile)
    if not isinstance(parsed, dict):
        raise ValueError('Invalid VPN configuration')
    path = directory / 'xray.json'
    path.write_text(profile, encoding='utf-8')
    path.chmod(0o600)
    process_env = {'PATH': env.get('PATH', '')}
    if env.get('XRAY_LOCATION_ASSET'):
        process_env['XRAY_LOCATION_ASSET'] = env['XRAY_LOCATION_ASSET']
    process = subprocess.Popen(['xray', 'run', '-c', str(path)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, env=process_env)
    # The monitor always sends the probe through this local SOCKS proxy.
    env['VPN_MONITOR_VPN_PROXY'] = 'socks5h://127.0.0.1:1080'
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and process.poll() is None:
        try:
            with socket.create_connection(('127.0.0.1', 1080), timeout=0.25):
                return process
        except OSError:
            time.sleep(0.25)
    return process


def failing(code):
    def check():
        raise CheckFailed(code)
    return check


def run(values, run_id, *, publish=True, reasons=None):
    env = dict(values)
    target, token = env.get('VPN_STATUS_INGEST_URL', ''), env.get('VPN_STATUS_INGEST_TOKEN', '')
    if publish and (not is_https(target) or not token or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', run_id)):
        raise ValueError('Status ingest is not configured')
    site_url = env.get('VPN_MONITOR_SITE_URL', '').strip()
    if site_url and not is_public_site_url(site_url):
        raise ValueError('Monitor site URL must use a public HTTPS domain without sslip.io or raw IP')
    with tempfile.TemporaryDirectory(prefix='vpn-probe-') as temporary:
        directory = Path(temporary)
        process = None
        try:
            telegram_error = False
            vpn_error = False
            try:
                prepare_session(env, directory)
            except (ValueError, OSError):
                telegram_error = True
            try:
                process = start_vpn(env, directory)
            except (ValueError, OSError):
                vpn_error = True
            now = datetime.now(timezone.utc)
            checks = configured_checks(env, now)
            if telegram_error:
                checks['telegram_bot'] = failing('bad_session_secret')
            if vpn_error and env.get('VPN_MONITOR_EGRESS_PROBE_URL') and env.get('VPN_MONITOR_EGRESS_IP'):
                checks['vpn_egress'] = failing('bad_vpn_config_secret')
            report = snapshot(checks, {}, now, measure_latency=True, reasons=reasons)
            if not publish:
                return report
            # This allowlist excludes credentials, URLs, proxy addresses and raw responses.
            payload = {'run_id': run_id, 'checked_at': report['checked_at'], 'components': {
                name: {'status': state['status'], 'latency_ms': state['latency_ms']}
                for name, state in report['components'].items()
            }}
            request = Request(target, data=json.dumps(payload).encode('utf-8'), method='POST', headers={
                'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
            with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=20) as response:
                if response.status not in (200, 201, 202):
                    raise RuntimeError('Status ingest failed')
            return report
        finally:
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def main():
    try:
        publish = sys.argv[1:] != ['--preflight']
        run_id = os.environ.get('GITHUB_RUN_ID', '') + '_' + os.environ.get('GITHUB_RUN_ATTEMPT', '1')
        reasons = {}
        report = run(os.environ, run_id, publish=publish, reasons=reasons)
        print('Измерения отправлены.' if publish else 'Измерения без публикации.')
        for name, state in report['components'].items():
            print(f"{name}: {state['status']}" + (f" ({reasons[name]})" if name in reasons else ''))
        return int(any(state['status'] != 'operational' for state in report['components'].values()))
    except (OSError, ValueError, RuntimeError, HTTPError, URLError, subprocess.SubprocessError) as error:
        # Error messages and request URLs may contain private subscription material.
        print('Проверка не завершена:', type(error).__name__, file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
