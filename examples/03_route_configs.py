from flask import Flask, jsonify, request
from flask_waf import WAF


app = Flask(__name__)
WAF(
    app,
    config={
        'max_query_params': 20,
        'route_configs': {
            '/public/search': {
                'max_query_params': 5,
                'rate_limit': 200,
            },
            '/admin/status': {
                'max_query_params': 2,
                'rate_limit': 20,
                'security_headers': {'X-Frame-Options': 'DENY'},
            },
        },
    },
)


@app.route('/public/search')
def search():
    return jsonify({'query': request.args.get('q', '')})


@app.route('/admin/status')
def status():
    return jsonify({'status': 'ok'})


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
