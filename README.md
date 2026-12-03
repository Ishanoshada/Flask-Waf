## Flask-WAF

Current release: **2.1.2**

Flask-WAF is an advanced Web Application Firewall (WAF) extension for Flask applications. It provides comprehensive protection against various web application threats, enhancing the security of your Flask-based web applications.

## Table of Contents

1. [Features](#features)
2. [Installation](#installation)
3. [Quick Start](#quick-start)
4. [Examples](#examples)
5. [Run Tests and Demo](#run-tests-and-demo)
6. [Configuration](#configuration)
7. [Advanced Usage](#advanced-usage)
8. [API Reference](#api-reference)
9. [Contributing](#contributing)
10. [License](#license)

## Features

- Advanced rule engine for detecting and blocking malicious requests
- Optional OWASP Top 10:2025-aligned request signatures
- Session protection helper utilities
- Content Security Policy (CSP) implementation
- Threat intelligence integration
- Anomaly detection to identify unusual patterns
- Rate limiting with in-memory storage or an optional shared Redis backend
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

## Examples

The [`examples/`](examples/) directory contains 15 standalone Flask apps. From
the repository root, install the package in editable mode and run one example
at a time; each app listens on `http://127.0.0.1:5000/`.

```bash
python -m pip install -e .
python examples/01_basic_app.py
```

| Script | Demonstrates |
| --- | --- |
| [`01_basic_app.py`](examples/01_basic_app.py) | Minimal Flask app protected by the default WAF |
| [`02_request_limits.py`](examples/02_request_limits.py) | Request size, URL, query, header, and rate limits |
| [`03_route_configs.py`](examples/03_route_configs.py) | Exact-path configuration overrides |
| [`04_custom_rule.py`](examples/04_custom_rule.py) | Adding a custom request-matching rule |
| [`05_owasp_profile.py`](examples/05_owasp_profile.py) | Opting into built-in OWASP request signatures |
| [`06_security_headers.py`](examples/06_security_headers.py) | Configurable headers and HTTPS-only HSTS |
| [`07_content_security_policy.py`](examples/07_content_security_policy.py) | A custom Content Security Policy |
| [`08_redis_rate_limit.py`](examples/08_redis_rate_limit.py) | Shared rate limits using Redis |
| [`09_json_api.py`](examples/09_json_api.py) | JSON API request inspection |
| [`10_form_endpoint.py`](examples/10_form_endpoint.py) | Form request handling |
| [`11_upload_size_limit.py`](examples/11_upload_size_limit.py) | Enforcing a request body limit on uploads |
| [`12_route_rate_limits.py`](examples/12_route_rate_limits.py) | Separate per-route rate limits |
| [`13_threat_intelligence.py`](examples/13_threat_intelligence.py) | Adding a custom threat-intelligence pattern |
| [`14_session_protection.py`](examples/14_session_protection.py) | Session binding and validation helper usage |
| [`15_anomaly_detection.py`](examples/15_anomaly_detection.py) | Configuring request anomaly thresholds |

The Redis example requires `pip install "flask-waf[redis]"`, a running Redis
service, and a `REDIS_URL` environment variable. For PowerShell, set it with
`$env:REDIS_URL = "redis://localhost:6379/0"` before launching that script.
The session example generates a development secret when `FLASK_SECRET_KEY` is
unset; configure a stable, secret value in the environment for deployments.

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
    "security_headers": {
        "X-Frame-Options": "DENY",
        "Strict-Transport-Security": "max-age=31536000",
    },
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
detection, security headers, Content Security Policy, and `owasp_top10`. A
route-specific rate limit and anomaly detector maintain state separately from
the global settings.

### Security Headers

The default security-header policy can be customized with the `security_headers`
mapping. Override a header with a string value, or set it to `None` to omit it.
`Content-Security-Policy` is configured separately through
`content_security_policy`. The default HSTS policy is sent only for requests
Flask recognizes as HTTPS; it is omitted for HTTP requests even when configured.
When TLS terminates at a reverse proxy, configure Flask/Werkzeug to trust the
forwarded scheme only from your known proxy, or `request.is_secure` may not
reflect the external HTTPS connection.

### Shared Rate-Limit Storage

Rate limiting uses process-local memory by default. For limits shared across
workers and restarts, install the optional Redis dependency and provide a Redis
client:

```shell
pip install "flask-waf[redis]"
```

```python
import os
import redis
from flask_waf import RedisRateLimiterBackend, WAF

app = Flask(__name__)
redis_client = redis.Redis.from_url(os.environ["REDIS_URL"])
waf = WAF(
    app,
    rate_limiter_backend=RedisRateLimiterBackend(redis_client),
)
```

The Redis backend uses an atomic sliding-window operation and expires keys
automatically. Redis connection or command errors are propagated; the WAF does
not silently fall back to local limits. Route-specific limits use distinct
namespaces while sharing the configured backend. Redis is optional and is not
required when using the default in-memory backend.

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
