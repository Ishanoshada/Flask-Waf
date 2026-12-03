from flask import Flask, jsonify
from flask_waf import WAF


app = Flask(__name__)
WAF(
    app,
    config={
        'rate_limit': 100,
        'route_configs': {
            '/api/expensive': {'rate_limit': 5},
        },
    },
)


@app.route('/')
def index():
    return jsonify({'message': 'Global limit: 100 requests per minute.'})


@app.route('/api/expensive')
def expensive():
    return jsonify({'message': 'This route has a separate limit of 5 per minute.'})


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
