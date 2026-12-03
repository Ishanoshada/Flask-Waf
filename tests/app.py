from html import escape
from urllib.parse import quote
from flask import Flask, request, jsonify
from flask import url_for
from flask_waf import WAF, Rule

app = Flask(__name__)
app.config['SECRET_KEY'] = 'change-this-to-a-long-random-string'  # required for session protection

ADDITIONAL_ATTEMPTS = [
    ('XSS variant 1', '<script src=x></script>'),
    ('XSS variant 2', '<img onerror=blocked>'),
    ('XSS variant 3', '<svg onload=blocked>'),
    ('XSS variant 4', 'javascript:blocked'),
    ('XSS variant 5', '<body onload=blocked>'),
    ('SQLi variant 1', '1 OR 1=1'),
    ('SQLi variant 2', "' OR 'a'='a"),
    ('SQLi variant 3', "1' AND '1'='1"),
    ('SQLi variant 4', 'UNION SELECT value FROM records'),
    ('SQLi variant 5', 'DROP TABLE records'),
]

# ------------------------------------------------------------------
# 1. WAF configuration (all features are optional but recommended)
# ------------------------------------------------------------------
waf_config = {
    # Basic request limits
    "max_request_size": 1048576,          # 1 MB
    "max_url_length": 2083,
    "max_query_params": 100,
    "max_headers": 100,
    "required_headers": ["Host", "User-Agent"],

    # Rate limiting (requests per minute per IP)
    "rate_limit": 100,
    "owasp_top10": True,

    # Content Security Policy – helps mitigate XSS
    "content_security_policy": {
        "default-src": ["'self'"],
        "script-src": ["'self'"],           # no inline scripts
        "style-src": ["'self'", "'unsafe-inline'"],
    },

    # Simple anomaly detection
    "anomaly_detection": {
        "request_threshold": 1000,
        "time_window": 60
    }
}

waf = WAF(app, config=waf_config)   # attaches the WAF to the Flask app

# ------------------------------------------------------------------
# 2. (Optional) Add a custom rule for extra XSS coverage
# ------------------------------------------------------------------
xss_rule = Rule(
    name='Custom XSS Pattern',
    pattern=r'(<script\b[^>]*>|javascript\s*:|onerror\s*=|onload\s*=)',
    locations=['params', 'form', 'json', 'headers'],
    severity='high',
    description='Potential Cross‑Site Scripting attempt detected'
)
waf.rule_engine.add_rule(xss_rule)   # extend the built‑in ruleset

# ------------------------------------------------------------------
# 3. Demo routes
# ------------------------------------------------------------------
@app.route('/')
def index():
    xss_payload = '<script>alert(1)</script>'
    sqli_payload = "1' OR '1'='1"
    xss_url = f"{url_for('reflect')}?name={quote(xss_payload, safe='()/')}"
    sqli_url = f"{url_for('reflect')}?name={quote(sqli_payload, safe='')}"
    safe_url = url_for('safe', name='Alice')
    additional_links = []
    for label, payload in ADDITIONAL_ATTEMPTS:
        attack_url = f"{url_for('reflect')}?name={quote(payload, safe='()/')}"
        additional_links.append(
            f'<li><a href="{escape(attack_url, quote=True)}">'
            f'{escape(label)} (should be blocked)</a></li>'
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Flask-WAF Demo</title>
</head>
<body>
  <main>
    <h1>Flask-WAF Demo</h1>
    <p>Try these test URLs:</p>
    <ul>
      <li><a href="{safe_url}">Safe request</a></li>
      <li><a href="{xss_url}">XSS attempt (should be blocked)</a></li>
      <li><a href="{sqli_url}">SQLi attempt (should be blocked)</a></li>
      {''.join(additional_links)}
    </ul>
  </main>
</body>
</html>"""

@app.route('/safe')
def safe():
    name = request.args.get('name', 'Guest')
    return f"<p>Hello, {escape(name)}!</p>"

@app.route('/reflect')
def reflect():
    """Reflect input safely; the WAF should still block malicious requests."""
    name = request.args.get('name', '')
    return f"<p>You sent: {escape(name)}</p>"

@app.route('/submit', methods=['POST'])
def submit():
    """Example POST endpoint – the WAF inspects form/json data as well."""
    data = request.get_json(silent=True) or request.form
    return jsonify({"received": data})

# ------------------------------------------------------------------
# 4. Run the server with threading enabled
# ------------------------------------------------------------------
if __name__ == '__main__':
    # Using `threaded=True` lets Flask handle each request in a separate thread.
    # This is the standard way to enable threading for Flask’s built‑in server.
    app.run(
        host='127.0.0.1',
        port=5000,
        debug=False,
        threaded=True      # <-- threading enabled
    )