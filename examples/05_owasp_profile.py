from flask import Flask, jsonify, request
from flask_waf import WAF


app = Flask(__name__)
WAF(
    app,
    config={
        'owasp_top10': True,
        'anomaly_detection': {'request_threshold': 1000},
    },
)


@app.route('/')
def index():
    return jsonify({'message': 'The built-in request-signature profile is enabled.'})


@app.route('/lookup')
def lookup():
    return jsonify({'value': request.args.get('value', '')})


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
