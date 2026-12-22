import unittest
from urllib.error import HTTPError
from unittest.mock import patch, MagicMock

import external_probe
from monitor_vpn import CheckFailed, configured_checks, snapshot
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
