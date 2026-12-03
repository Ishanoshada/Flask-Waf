import pytest
from flask import Flask, request

from flask_waf import WAF


OWASP_REQUEST_CASES = [
    ('SQL tautology', '/probe', "1' OR '1'='1", 'SQL Injection'),
    ('SQL command keyword', '/probe', 'SELECT value FROM records', 'SQL Injection'),
    ('SQL boolean expression', '/probe', '1 AND 2=2', 'SQL Injection'),
    ('SQL update keyword', '/probe', 'UPDATE records SET value=1', 'SQL Injection'),
    ('NoSQL operator', '/probe', '{"$ne": null}', 'NoSQL Injection'),
    ('NoSQL query operator', '/probe', '$where', 'NoSQL Injection'),
    ('SSTI expression', '/probe', '{{7*7}}', 'Server-Side Template Injection'),
    ('SSTI directive', '/probe', '{% print(7*7) %}', 'Server-Side Template Injection'),
    ('XSS script element', '/probe', '<script>alert(1)</script>', 'XSS'),
    ('XSS event attribute', '/probe', '<img onerror=blocked>', 'XSS'),
    ('XSS script URL', '/probe', 'javascript:blocked', 'XSS'),
    ('Unix path traversal', '/probe', '../../private.txt', 'Path Traversal'),
    ('Windows path traversal', '/probe', '..\\private.txt', 'Path Traversal'),
    ('Environment file path', '/.env', '', 'Sensitive File Access'),
    ('Git metadata path', '/.git/config', '', 'Sensitive File Access'),
    ('Command separator', '/probe', '; echo blocked', 'Command Injection'),
    ('Command pipe', '/probe', '| echo blocked', 'Command Injection'),
    ('File URL', '/probe', 'file://example.invalid/resource', 'File Inclusion'),
    ('Loopback URL', '/probe', 'http://127.0.0.1/admin', 'SSRF Target'),
    ('Metadata URL', '/probe', 'http://169.254.169.254/latest/meta-data/', 'SSRF Target'),
]


@pytest.mark.parametrize(
    ('case_name', 'path', 'payload', 'expected_rule'),
    OWASP_REQUEST_CASES,
    ids=[case[0] for case in OWASP_REQUEST_CASES],
)
def test_owasp_profile_blocks_request_signatures(
    case_name, path, payload, expected_rule, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.add_url_rule('/', 'index', lambda: 'ok')
    app.add_url_rule('/<path:requested_path>', 'probe', lambda requested_path: 'ok')
    waf = WAF(
        app,
        config={
            'owasp_top10': True,
            'rate_limit': 100,
            'anomaly_detection': {'request_threshold': 1000},
        },
    )
    query_string = {'value': payload} if payload else None

    with app.test_request_context(path, query_string=query_string):
        violations = waf.rule_engine.check_request(
            request,
            include_builtin=waf.config.owasp_top10,
        )

    assert any(rule_name == expected_rule for rule_name, _ in violations), (
        f'{case_name} did not match {expected_rule}'
    )

    response = app.test_client().get(path, query_string=query_string)

    assert response.status_code == 403, f'{case_name} was not blocked'
