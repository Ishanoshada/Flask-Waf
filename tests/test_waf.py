from pathlib import Path
import runpy
from urllib.parse import quote

from flask import Flask, request
import pytest

from flask_waf import Rule, WAF


XSS_ATTEMPTS = [
    '<script>alert(1)</script>',
    '<ScRiPt>alert(1)</ScRiPt>',
    '<script src=x></script>',
    '<img onerror=blocked>',
    '<svg onload=blocked>',
    '<body onload=blocked>',
    '<div onclick=blocked>',
    '<a href=javascript:blocked>',
    'javascript:blocked',
    '<iframe src=javascript:blocked>',
]

SQLI_ATTEMPTS = [
    "1' OR '1'='1",
    '1 OR 1=1',
    "' OR 'a'='a",
    "1' AND '1'='1",
    'SELECT value FROM records',
    'UNION SELECT value FROM records',
    'DROP TABLE records',
    'UPDATE records SET value=1',
    "'; DELETE FROM records",
    'ALTER TABLE records ADD value',
]

OTHER_OWASP_ATTEMPTS = [
    ('NoSQL injection', '/', {'filter': '{"$ne": null}'}),
    ('Template injection', '/', {'template': '{{7*7}}'}),
    ('SSRF target', '/', {'url': 'http://169.254.169.254/latest/meta-data/'}),
    ('Sensitive file access', '/.env', {}),
]


def create_app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.config['SECRET_KEY'] = 'test-secret'
    waf = WAF(
        app,
        config={
            'owasp_top10': True,
            'anomaly_detection': {'request_threshold': 1000},
        },
    )
    app.add_url_rule('/', 'index', lambda: 'ok')
    return app, waf


def test_custom_rule_blocks_matching_request(tmp_path, monkeypatch):
    app, waf = create_app(tmp_path, monkeypatch)
    waf.rule_engine.add_rule(
        Rule('Custom XSS Pattern', r'<script\b', ['params', 'form', 'json', 'headers'])
    )

    response = app.test_client().get('/?value=%3Cscript%3E')

    assert response.status_code == 403


def test_non_matching_request_reaches_view(tmp_path, monkeypatch):
    app, waf = create_app(tmp_path, monkeypatch)
    waf.rule_engine.add_rule(Rule('Custom XSS Pattern', r'<script\b', ['params']))

    response = app.test_client().get('/?value=hello')

    assert response.status_code == 200
    assert response.get_data(as_text=True) == 'ok'


def test_builtin_sql_rule_blocks_or_tautology(tmp_path, monkeypatch):
    app, _ = create_app(tmp_path, monkeypatch)

    response = app.test_client().get("/?name=1%27%20OR%20%271%27%3D%271")

    assert response.status_code == 403


@pytest.mark.parametrize(
    ('attack_type', 'payload'),
    [('XSS', payload) for payload in XSS_ATTEMPTS]
    + [('SQLi', payload) for payload in SQLI_ATTEMPTS],
)
def test_builtin_rules_block_attack_attempts(
    attack_type, payload, tmp_path, monkeypatch
):
    app, _ = create_app(tmp_path, monkeypatch)

    response = app.test_client().get('/', query_string={'value': payload})

    assert response.status_code == 403, f'{attack_type} payload was not blocked: {payload}'


@pytest.mark.parametrize(
    ('attack_type', 'path', 'query_string'),
    OTHER_OWASP_ATTEMPTS,
)
def test_additional_owasp_request_signatures_block(
    attack_type, path, query_string, tmp_path, monkeypatch
):
    app, _ = create_app(tmp_path, monkeypatch)

    response = app.test_client().get(path, query_string=query_string)

    assert response.status_code == 403, f'{attack_type} was not blocked'


def test_owasp_rules_are_disabled_by_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.add_url_rule('/', 'index', lambda: 'ok')
    WAF(app, config={'anomaly_detection': {'request_threshold': 1000}})

    response = app.test_client().get('/', query_string={'value': '<script>'})

    assert response.status_code == 200


def test_owasp_rules_can_be_enabled_with_configuration(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.add_url_rule('/', 'index', lambda: 'ok')
    WAF(
        app,
        config={
            'owasp_top10': True,
            'anomaly_detection': {'request_threshold': 1000},
        },
    )

    response = app.test_client().get('/', query_string={'value': '<script>'})

    assert response.status_code == 403


def test_custom_rules_still_run_when_owasp_bundle_is_disabled(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.add_url_rule('/', 'index', lambda: 'ok')
    waf = WAF(
        app,
        config={
            'owasp_top10': False,
            'anomaly_detection': {'request_threshold': 1000},
        },
    )
    waf.rule_engine.add_rule(Rule('Custom marker', r'custom-marker', ['params']))

    response = app.test_client().get('/', query_string={'value': 'custom-marker'})

    assert response.status_code == 403


def test_route_can_override_owasp_bundle_setting(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.add_url_rule('/', 'index', lambda: 'ok')
    app.add_url_rule('/legacy', 'legacy', lambda: 'ok')
    WAF(
        app,
        config={
            'owasp_top10': True,
            'anomaly_detection': {'request_threshold': 1000},
            'route_configs': {'/legacy': {'owasp_top10': False}},
        },
    )
    client = app.test_client()

    assert client.get('/?value=<script>').status_code == 403
    assert client.get('/legacy?value=<script>').status_code == 200


def test_demo_app_blocks_sql_injection_attempt(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    demo = runpy.run_path(str(Path(__file__).with_name('app.py')))

    response = demo['app'].test_client().get(
        "/reflect?name=1%27%20OR%20%271%27%3D%271"
    )

    assert response.status_code == 403


def test_demo_app_blocks_xss_attempt(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    demo = runpy.run_path(str(Path(__file__).with_name('app.py')))

    response = demo['app'].test_client().get(
        '/reflect', query_string={'name': '<script>alert(1)</script>'}
    )

    assert response.status_code == 403


def test_demo_index_generates_encoded_attack_links(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    demo = runpy.run_path(str(Path(__file__).with_name('app.py')))

    response = demo['app'].test_client().get('/')
    body = response.get_data(as_text=True)

    assert response.status_code == 200
    assert '<h1>Flask-WAF Demo</h1>' in body
    assert 'Try these test URLs:' in body
    assert '/safe?name=Alice' in body
    assert '/reflect?name=%3Cscript%3Ealert(1)%3C/script%3E' in body
    assert "/reflect?name=1%27%20OR%20%271%27%3D%271" in body


def test_demo_page_additional_attempts_are_linked_and_blocked(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    demo = runpy.run_path(str(Path(__file__).with_name('app.py')))
    client = demo['app'].test_client()

    page = client.get('/')
    body = page.get_data(as_text=True)
    assert page.status_code == 200

    for label, payload in demo['ADDITIONAL_ATTEMPTS']:
        encoded_url = f"/reflect?name={quote(payload, safe='()/')}"
        assert label in body
        assert encoded_url in body

        response = client.get('/reflect', query_string={'name': payload})
        assert response.status_code == 403, f'{label} was not blocked'


def test_documented_threat_intel_and_logging_apis(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    waf = WAF()
    waf.threat_intel.add_malicious_pattern(r'malware\.test')
    waf.threat_intel.add_malicious_ip_range('198.51.100.10', '198.51.100.20')

    with app.test_request_context('/?target=malware.test'):
        assert waf.threat_intel.is_malicious(request)

    with app.test_request_context(
        '/', environ_base={'REMOTE_ADDR': '198.51.100.15'}
    ):
        assert waf.threat_intel.is_malicious(request)

    log_file = tmp_path / 'custom-waf.log'
    waf.logger.set_log_file(log_file)
    waf.logger.log_error('README API check')

    assert 'README API check' in log_file.read_text(encoding='utf-8')


def test_custom_rule_checks_form_json_and_headers(tmp_path, monkeypatch):
    app, waf = create_app(tmp_path, monkeypatch)
    waf.rule_engine.add_rule(
        Rule('Custom test', r'blocked-value', ['form', 'json', 'headers'])
    )
    client = app.test_client()

    form_response = client.post('/', data={'value': 'blocked-value'})
    json_response = client.post('/', json={'value': 'blocked-value'})
    header_response = client.get('/', headers={'X-Test': 'blocked-value'})

    assert form_response.status_code == 403
    assert json_response.status_code == 403
    assert header_response.status_code == 403


def test_custom_rule_checks_url_path(tmp_path, monkeypatch):
    app, waf = create_app(tmp_path, monkeypatch)
    app.add_url_rule('/<value>', 'value', lambda value: value)
    waf.rule_engine.add_rule(Rule('Custom path test', r'blocked-value', ['path']))

    response = app.test_client().get('/blocked-value')

    assert response.status_code == 403


def test_disallowed_request_content_type_is_rejected(tmp_path, monkeypatch):
    app, _ = create_app(tmp_path, monkeypatch)

    response = app.test_client().post(
        '/', data='payload', content_type='application/xml'
    )

    assert response.status_code == 415


def test_configured_content_security_policy_is_used(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    waf = WAF(
        app,
        config={
            'content_security_policy': {
                'default-src': ["'none'"],
                'img-src': ['https:'],
            },
            'anomaly_detection': {'request_threshold': 1000, 'time_window': 120},
        },
    )

    response = app.test_client().get('/')

    assert response.headers['Content-Security-Policy'] == "default-src 'none'; img-src https:"
    assert waf.anomaly_detection.threshold == 1000
    assert waf.anomaly_detection.reset_interval == 120


def test_route_config_overrides_global_settings_for_exact_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.add_url_rule('/relaxed', 'relaxed', lambda: 'ok')
    app.add_url_rule('/relaxed/', 'relaxed_slash', lambda: 'ok')
    app.add_url_rule('/strict', 'strict', lambda: 'ok')
    WAF(
        app,
        config={
            'max_query_params': 1,
            'content_security_policy': {'default-src': ["'self'"]},
            'anomaly_detection': {'request_threshold': 1000},
            'route_configs': {
                '/relaxed': {
                    'max_query_params': 2,
                    'content_security_policy': {'img-src': ['https:']},
                },
            },
        },
    )
    client = app.test_client()

    relaxed = client.get('/relaxed?a=1&b=2')
    strict = client.get('/strict?a=1&b=2')
    trailing_slash = client.get('/relaxed/?a=1&b=2')

    assert relaxed.status_code == 200
    assert relaxed.headers['Content-Security-Policy'] == "default-src 'self'; img-src https:"
    assert strict.status_code == 400
    assert trailing_slash.status_code == 400


def test_route_specific_rate_limit_and_anomaly_settings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.add_url_rule('/limited', 'limited', lambda: 'ok')
    app.add_url_rule('/sensitive', 'sensitive', lambda: 'ok')
    WAF(
        app,
        config={
            'rate_limit': 100,
            'anomaly_detection': {'request_threshold': 1000},
            'route_configs': {
                '/limited': {'rate_limit': 1},
                '/sensitive': {
                    'anomaly_detection': {
                        'request_threshold': 1,
                        'time_window': 60,
                    },
                },
            },
        },
    )
    client = app.test_client()

    assert client.get('/limited').status_code == 200
    assert client.get('/limited').status_code == 429
    assert client.get('/sensitive').status_code == 200
    assert client.get('/sensitive').status_code == 403


def test_security_headers_are_configurable_and_hsts_is_https_only(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.add_url_rule('/', 'index', lambda: 'ok')
    WAF(
        app,
        config={
            'anomaly_detection': {'request_threshold': 1000},
            'security_headers': {
                'X-Frame-Options': 'DENY',
                'X-XSS-Protection': None,
                'Strict-Transport-Security': 'max-age=600',
            },
        },
    )
    client = app.test_client()

    http_response = client.get('/', base_url='http://localhost')
    https_response = client.get('/', base_url='https://localhost')

    assert http_response.headers['X-Frame-Options'] == 'DENY'
    assert 'X-XSS-Protection' not in http_response.headers
    assert 'Strict-Transport-Security' not in http_response.headers
    assert https_response.headers['Strict-Transport-Security'] == 'max-age=600'


def test_route_security_headers_override_global_and_can_be_disabled(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.add_url_rule('/', 'index', lambda: 'ok')
    app.add_url_rule('/private', 'private', lambda: 'ok')
    WAF(
        app,
        config={
            'anomaly_detection': {'request_threshold': 1000},
            'security_headers': {
                'X-Frame-Options': 'SAMEORIGIN',
                'Referrer-Policy': 'strict-origin-when-cross-origin',
                'Strict-Transport-Security': None,
            },
            'route_configs': {
                '/private': {
                    'security_headers': {
                        'X-Frame-Options': 'DENY',
                        'Referrer-Policy': None,
                    },
                },
            },
        },
    )
    client = app.test_client()

    response = client.get('/private', base_url='https://localhost')

    assert response.headers['X-Frame-Options'] == 'DENY'
    assert 'Referrer-Policy' not in response.headers
    assert 'Strict-Transport-Security' not in response.headers
