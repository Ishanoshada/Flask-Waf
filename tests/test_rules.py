from flask import Flask, request
import pytest

from flask_waf import Rule, RuleEngine


def test_rule_accepts_optional_metadata():
    rule = Rule(
        name='Custom XSS Pattern',
        pattern=r'<script\b',
        locations=['params'],
        severity='high',
        description='Potential cross-site scripting attempt',
    )

    assert rule.check('<script>alert(1)</script>')
    assert rule.severity == 'high'
    assert rule.description == 'Potential cross-site scripting attempt'


def test_default_rules_have_owasp_2025_categories():
    engine = RuleEngine()

    categories = {
        rule.owasp_category
        for rule in engine.default_rules
        if rule.owasp_category is not None
    }

    assert 'A01:2025 Broken Access Control' in categories
    assert 'A05:2025 Injection' in categories


def test_rule_engine_adds_and_removes_custom_rule():
    engine = RuleEngine()
    custom_rule = Rule('Custom test', r'blocked-value', ['params'])

    engine.add_rule(custom_rule)
    with Flask(__name__).test_request_context('/?value=blocked-value'):
        assert ('Custom test', 'URL parameters') in engine.check_request(request)

    assert engine.remove_rule('Custom test')
    assert not engine.remove_rule('Custom test')


def test_sql_rule_checks_parameter_values_not_names():
    engine = RuleEngine()

    with Flask(__name__).test_request_context('/?SELECT=ordinary-text'):
        violations = engine.check_request(request)

    assert not any(rule_name == 'SQL Injection' for rule_name, _ in violations)


def test_rule_engine_rejects_non_rule_values():
    engine = RuleEngine()

    with pytest.raises(TypeError, match='rule must be a Rule instance'):
        engine.add_rule(object())
