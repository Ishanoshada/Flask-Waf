from flask import Flask, jsonify
from flask_waf import WAF


app = Flask(__name__)
WAF(
    app,
    config={
        'anomaly_detection': {
            'request_threshold': 20,
            'time_window': 60,
        },
    },
)


@app.route('/')
def index():
    return jsonify({
        'message': 'Anomaly detection is configured.',
        'note': 'Requests above the per-client threshold are blocked.',
    })


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
