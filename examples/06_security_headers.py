from flask import Flask, jsonify
from flask_waf import WAF


app = Flask(__name__)
WAF(
    app,
    config={
        'security_headers': {
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'no-referrer',
            'Strict-Transport-Security': 'max-age=31536000',
        },
    },
)


@app.route('/')
def index():
    return jsonify({'message': 'HSTS is emitted only when Flask sees an HTTPS request.'})


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
