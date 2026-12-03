## Flask-WAF

Current release: **2.1.2**

Flask-WAF is an advanced Web Application Firewall (WAF) extension for Flask applications. It provides comprehensive protection against various web application threats, enhancing the security of your Flask-based web applications.

## Table of Contents

1. [Features](#features)
2. [Installation](#installation)
3. [Quick Start](#quick-start)
4. [Run Tests and Demo](#run-tests-and-demo)
5. [Configuration](#configuration)
6. [Advanced Usage](#advanced-usage)
7. [API Reference](#api-reference)
8. [Contributing](#contributing)
9. [License](#license)

## Features

- Advanced rule engine for detecting and blocking malicious requests
- Optional OWASP Top 10:2025-aligned request signatures
- Session protection helper utilities
- Content Security Policy (CSP) implementation
- Threat intelligence integration
- Anomaly detection to identify unusual patterns
- Rate limiting to prevent abuse
- Logging helpers for request and block events
- Customizable security rules and policies

## Installation

You can install Flask-WAF using pip:

```bash
pip install flask-waf
```

Alternatively, you can install from the source:

```shellscript
git clone https://github.com/Ishanoshada/flask-waf.git
cd flask-waf
pip install -e .
```

## Quick Start

Here's a simple example of how to use Flask-WAF:

```python
from flask import Flask
from flask_waf import WAF

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key'  # Needed if your app uses Flask sessions
waf = WAF(app)

@app.route('/')
def hello_world():
    return 'Hello, World!'

if __name__ == '__main__':
    app.run(host='127.0.0.1', debug=False)
```

This basic setup applies the WAF's request limits and security headers. The
OWASP request-rule bundle is opt-in and can be enabled in the configuration.

## Run Tests and Demo

Install the package and pytest, then run the test suite:

```bash
python -m pip install -e .
python -m pip install pytest
python -m pytest tests/ -v
```

The suite includes 20 OWASP-profile request-signature cases across SQLi,
NoSQL, XSS, template injection, path traversal, sensitive-file requests,
command/file inclusion, and SSRF patterns.

To open the demo page and try its safe and blocked-request links:

```bash
python tests/app.py
```

Then visit <http://127.0.0.1:5000/>. The safe request should return HTTP 200;
the XSS and SQLi examples should be blocked with HTTP 403.

## Configuration

Flask-WAF can be configured using a JSON file or by passing a dictionary to the WAF constructor. Here's an example configuration:

```python
waf_config = {
    "max_request_size": 1048576,  # 1MB
    "allowed_content_types": [
        "application/x-www-form-urlencoded",
        "application/json",
        "multipart/form-data"
    ],
    "max_url_length": 2083,
    "max_query_params": 100,
    "max_headers": 100,
    "required_headers": ["Host", "User-Agent"],
    "rate_limit": 100,  # requests per minute
    "owasp_top10": True,
    "content_security_policy": {
        "default-src": ["'self'"],
        "script-src": ["'self'", "'unsafe-inline'"],
        "style-src": ["'self'", "'unsafe-inline'"],
    },
    "anomaly_detection": {
        "request_threshold": 10,
        "time_window": 60
    }
}

waf = WAF(app, config=waf_config)
```

The built-in OWASP request rules are disabled by default. Set
`"owasp_top10": True` to enable them, or set it to `False` explicitly to keep
them off. This setting only controls the built-in request-rule bundle; custom
rules added through `waf.rule_engine.add_rule()` continue to run.

The request signatures cover selected patterns related to A01:2025 Broken
Access Control (such as path traversal and suspicious internal URL targets)
and A05:2025 Injection (such as SQL, XSS, command, NoSQL, and template
injection). These are heuristic filters, not complete coverage of either
category. This is not full coverage of A01 or A05, and the WAF does not
implement the application-level controls needed for A02:2025 Security
Misconfiguration, A03:2025 Software Supply Chain Failures, A04:2025
Cryptographic Failures, A06:2025 Insecure Design, A07:2025 Authentication
Failures, A08:2025 Software or Data Integrity Failures, A09:2025 Security
Logging and Alerting Failures, or A10:2025 Mishandling of Exceptional
Conditions. Use server-side authorization, safe query APIs, dependency
scanning, secure cryptography, and application-level security testing as
appropriate. See the [OWASP Top 10:2025](https://top10.owasp.org/2025/) for
the full list of risks and recommended controls.

You can also load the configuration from a JSON file:

```python
waf = WAF(app, config_file='waf_config.json')
```

### Route-Specific Configuration

Use `route_configs` to override settings for exact URL paths. A route override
only changes the keys it specifies; all other values inherit the global WAF
configuration. Paths match `request.path` exactly, without query strings.

```python
waf_config = {
    "rate_limit": 100,
    "max_request_size": 1048576,
    "route_configs": {
        "/public/report": {
            "rate_limit": 300,
            "max_request_size": 2097152,
        },
        "/admin": {
            "rate_limit": 20,
            "max_query_params": 10,
            "anomaly_detection": {
                "request_threshold": 5,
                "time_window": 60,
            },
            "content_security_policy": {
                "default-src": ["'self'"],
                "script-src": ["'self'"],
            },
        },
    },
}

waf = WAF(app, config=waf_config)
```

Route overrides can set request size, allowed content types, URL length,
query-parameter and header limits, required headers, rate limits, anomaly
detection, Content Security Policy, and `owasp_top10`. A route-specific rate
limit and anomaly detector maintain state separately from the global settings.

## Advanced Usage

### Custom Rules

You can add custom rules to the WAF's rule engine:

```python
from flask_waf import WAF, Rule

waf = WAF(app)

custom_rule = Rule(
    name='Custom SQL Injection Check',
    pattern=r'UNION\s+SELECT',
    locations=['params', 'form', 'json'],
    severity='high',
    description='Detected potential SQL injection attempt'
)

waf.rule_engine.add_rule(custom_rule)
```

Rules added this way are checked on each request. A matching rule is logged and
the request is blocked with an HTTP 403 response. `severity` and `description`
are optional metadata; they do not change the blocking behavior. Supported
locations are `params`, `form`, `json`, `headers`, and `path`.

### Threat Intelligence Integration

You can update the threat intelligence module with custom malicious patterns:

```python
waf.threat_intel.add_malicious_pattern(r'malware\.com')
waf.threat_intel.add_malicious_ip_range('192.0.2.0', '192.0.2.255')
```

### Logging

Flask-WAF provides comprehensive logging. You can customize the log file location:

```python
waf.logger.set_log_file('/path/to/waf.log')
```

## API Reference

### WAF Class

The main class for initializing the Web Application Firewall.

```python
class WAF:
    def __init__(self, app=None, config=None, config_file=None):
        ...

    def init_app(self, app):
        ...

    def check_request(self):
        ...

    def add_security_headers(self, response):
        ...
```

### Rule Class

Used for defining custom security rules.

```python
class Rule:
    def __init__(self, name, pattern, locations, severity='medium',
                 description='', owasp_category=None):
        ...

    def check(self, data):
        ...
```

### RuleEngine Class

Manages and applies security rules.

```python
class RuleEngine:
    def add_rule(self, rule):
        ...

    def remove_rule(self, rule_name):
        ...

    def check_request(self, request):
        ...
```

Built-in rules expose their related OWASP Top 10:2025 category through
`rule.owasp_category`. Category labels identify relevant request patterns;
they do not imply that a rule fully prevents that OWASP risk.

`remove_rule` removes the first matching rule and returns `True`; it returns
`False` when no rule with that name exists. `check_request` returns a list of
`(rule_name, location)` violation tuples.

## Contributing

We welcome contributions! Please open an issue or pull request in the project
repository.

## License

Flask-WAF is released under the MIT License. See the [LICENCE](LICENCE) file for more details.

**Repository Views** ![Views](https://profile-counter.glitch.me/flask-waf/count.svg)
