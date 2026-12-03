import re
from flask import request
import json

class Rule:
    def __init__(
        self,
        name,
        pattern,
        locations,
        severity='medium',
        description='',
        owasp_category=None,
    ):
        self.name = name
        self.pattern = re.compile(pattern, re.IGNORECASE)
        self.locations = locations
        self.severity = severity
        self.description = description
        self.owasp_category = owasp_category

    def check(self, data):
        return bool(self.pattern.search(str(data)))

class RuleEngine:
    def __init__(self):
        self.default_rules = [
            Rule(
                'SQL Injection',
                r'\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER)\b|'
                r'\b(?:OR|AND)\b\s*[\'"]?\s*\w+[\'"]?\s*=\s*[\'"]?\s*\w+[\'"]?',
                ['params', 'form', 'json'],
                owasp_category='A05:2025 Injection',
            ),
            Rule(
                'NoSQL Injection',
                r'\$(?:ne|eq|gt|gte|lt|lte|in|nin|where|regex|or|and)\b',
                ['params', 'form', 'json'],
                owasp_category='A05:2025 Injection',
            ),
            Rule(
                'Server-Side Template Injection',
                r'\{\{.*?\}\}|\{%.*?%\}|<%.*?%>',
                ['params', 'form', 'json'],
                owasp_category='A05:2025 Injection',
            ),
            Rule(
                'XSS',
                r'<script.*?>|<.*?on\w+\s*=|javascript:',
                ['params', 'form', 'json'],
                owasp_category='A05:2025 Injection',
            ),
            Rule(
                'Path Traversal',
                r'\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e/',
                ['params', 'path'],
                owasp_category='A01:2025 Broken Access Control',
            ),
            Rule(
                'Sensitive File Access',
                r'(?:^|/)(?:\.env(?:\.[\w-]+)?(?:/|$)|\.git(?:/|$)|'
                r'(?:secrets?|config)\.(?:json|ya?ml|ini)(?:/|$))',
                ['path'],
                owasp_category='A01:2025 Broken Access Control',
            ),
            Rule(
                'Command Injection',
                r';\s*(\w+\s+)*(\w+)|\||\$\(|\`',
                ['params', 'form', 'json'],
                owasp_category='A05:2025 Injection',
            ),
            Rule(
                'File Inclusion',
                r'\.\./|\.\.\\|file://',
                ['params', 'path'],
                owasp_category='A05:2025 Injection',
            ),
            Rule(
                'SSRF Target',
                r'\b(?:https?|ftp)://(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|'
                r'169\.254\.169\.254|metadata\.google\.internal|\[::1\])'
                r'(?::\d+)?(?:[/:?#]|$)',
                ['params', 'form', 'json'],
                owasp_category='A01:2025 Broken Access Control',
            ),
            Rule(
                'HTTP Response Splitting',
                r'\r|\n',
                ['headers'],
                owasp_category='A05:2025 Injection',
            ),
        ]
        self.rules = list(self.default_rules)

    def add_rule(self, rule):
        if not isinstance(rule, Rule):
            raise TypeError('rule must be a Rule instance')
        self.rules.append(rule)

    def remove_rule(self, rule_name):
        for index, rule in enumerate(self.rules):
            if rule.name == rule_name:
                del self.rules[index]
                return True
        return False

    def check_request(self, req, include_builtin=True):
        violations = []

        rules = self.rules
        if not include_builtin:
            rules = [rule for rule in self.rules if rule not in self.default_rules]

        for rule in rules:
            if 'params' in rule.locations and any(
                rule.check(value) for _, value in req.args.items(multi=True)
            ):
                violations.append((rule.name, 'URL parameters'))
            if 'form' in rule.locations and any(
                rule.check(value) for _, value in req.form.items(multi=True)
            ):
                violations.append((rule.name, 'Form data'))
            if 'json' in rule.locations and req.is_json:
                json_data = json.dumps(req.get_json(silent=True))
                if rule.check(json_data):
                    violations.append((rule.name, 'JSON data'))
            if 'headers' in rule.locations and any(
                rule.check(value)
                for header in req.headers.items()
                for value in header
            ):
                violations.append((rule.name, 'Headers'))
            if 'path' in rule.locations and rule.check(req.path):
                violations.append((rule.name, 'URL path'))

        return violations




