import json
import unittest
from urllib.error import HTTPError
from unittest.mock import patch, MagicMock

import external_probe
from monitor_vpn import CheckFailed, configured_checks, egress_ok, snapshot, subscription_url
from datetime import datetime, timezone


class ChecksTest(unittest.TestCase):
    def test_cabinet_no_fallback_html(self):
        now = datetime.now(timezone.utc)
        with patch('monitor_vpn.build_opener') as opener:
            html = MagicMock(status=200)
            html.headers.get_content_type.return_value = 'text/html'
            html.read.return_value = b'<div id="root"></div><script src="/assets/index-A.js"></script>'
            opener.return_value.open.return_value.__enter__.return_value = html
            checks = configured_checks({'VPN_MONITOR_CABINET_URL': 'https://app.example'}, now)
            self.assertFalse(checks['cabinet']())
            self.assertEqual(opener.return_value.open.call_args.args[0], 'https://app.example/assets/index-A.js')

    def test_missing_measurements_fail_without_post(self):
        with patch.object(external_probe, 'build_opener') as output:
            report = external_probe.run({}, '', publish=False)
            output.assert_not_called()
        self.assertEqual(len(report['components']), 6)
        with patch.object(external_probe.sys, 'argv', ['probe', '--preflight']), \
             patch.object(external_probe, 'run', return_value=report):
            self.assertEqual(external_probe.main(), 1)
            for state in report['components'].values():
                state['status'] = 'operational'
            self.assertEqual(external_probe.main(), 0)
            report['components']['cabinet']['status'] = 'incident'
            self.assertEqual(external_probe.main(), 1)

    def test_failure_reasons_never_expose_error_text(self):
        secret = 'https://sub.example/private-token'
        reasons = {}
        checks = {
            'website': MagicMock(side_effect=HTTPError(secret, 404, secret, {}, None)),
            'cabinet': MagicMock(side_effect=ValueError(secret)),
            'subscription': MagicMock(side_effect=CheckFailed('subscription_expired')),
        }
        report = snapshot(checks, {}, datetime.now(timezone.utc), reasons=reasons)
        self.assertEqual(reasons, {'website': 'http_404', 'cabinet': 'ValueError',
                                   'subscription': 'subscription_expired'})
        self.assertNotIn('private-token', str(reasons) + str(report))

    def test_subscription_host_override_keeps_private_path(self):
        values = {'VPN_MONITOR_SUBSCRIPTION_URL': 'https://old.example/token',
                  'VPN_MONITOR_SUBSCRIPTION_HOST': 'new.example'}
        self.assertEqual(subscription_url(values), 'https://new.example/token')
        self.assertEqual(subscription_url(values | {'VPN_MONITOR_SUBSCRIPTION_HOST': ''}), 'https://old.example/token')
        with self.assertRaises(CheckFailed):
            subscription_url(values | {'VPN_MONITOR_SUBSCRIPTION_HOST': 'evil.example/x?'})

    def test_every_subscription_route_gets_its_own_port(self):
        def vless(address):
            return {'tag': 'proxy', 'protocol': 'vless', 'settings': {'vnext': [{'address': address, 'port': 443}]}}
        direct = {'tag': 'direct', 'protocol': 'freedom'}
        text = json.dumps([{'outbounds': [vless('192.0.2.1'), direct]},
                           {'outbounds': [vless('192.0.2.2'), vless('192.0.2.1')]}])
        config, servers = external_probe.routes_from_subscription(text)
        self.assertEqual(servers, ['192.0.2.1', '192.0.2.2'])
        self.assertEqual([item['port'] for item in config['inbounds']], [1080, 1081])
        self.assertNotIn('freedom', [item['protocol'] for item in config['outbounds']])
        with self.assertRaises(CheckFailed):
            external_probe.routes_from_subscription(json.dumps({'outbounds': [direct]}))

    def test_one_broken_route_is_an_incident(self):
        proxies = 'socks5h://127.0.0.1:1080,socks5h://127.0.0.1:1081'
        replies = {'1080': '192.0.2.1', '1081': '198.51.100.9'}

        def curl(command, **_):
            port = command[command.index('--proxy') + 1].rsplit(':', 1)[1]
            return MagicMock(returncode=0, stdout=json.dumps({'ip': replies[port]}).encode())
        with patch('monitor_vpn.subprocess.run', side_effect=curl):
            with self.assertRaisesRegex(CheckFailed, '^1_of_2_routes_failed: unexpected_egress_ip$'):
                egress_ok(proxies, 'https://ip.example/', '192.0.2.1')
            self.assertTrue(egress_ok(proxies, 'https://ip.example/', '192.0.2.1,198.51.100.9'))
