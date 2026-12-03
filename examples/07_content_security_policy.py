from flask import Flask
from flask_waf import WAF


app = Flask(__name__)
WAF(
    app,
    config={
        'content_security_policy': {
            'default-src': ["'self'"],
            'script-src': ["'self'"],
            'style-src': ["'self'"],
            'img-src': ["'self'", 'data:'],
        },
    },
)


@app.route('/')
def index():
    return (
        '<!doctype html><html><head><title>CSP example</title></head>'
        '<body><h1>Content Security Policy example</h1></body></html>'
    )


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
