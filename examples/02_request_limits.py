from flask import Flask, jsonify, request
from flask_waf import WAF


app = Flask(__name__)
WAF(
    app,
    config={
        'max_request_size': 1024 * 1024,
        'max_url_length': 1024,
        'max_query_params': 10,
        'max_headers': 100,
        'rate_limit': 120,
    },
)


@app.route('/')
def index():
    return 'Request size, URL, query, header, and rate limits are enabled.'


@app.route('/echo', methods=['POST'])
def echo():
    return jsonify({'content_length': request.content_length or 0})


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
