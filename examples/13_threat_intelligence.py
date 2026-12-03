from flask import Flask, jsonify, request
from flask_waf import WAF


app = Flask(__name__)
waf = WAF(app)
waf.threat_intel.add_malicious_pattern(r'demo-blocked\.example')


@app.route('/check')
def check():
    return jsonify({'url': request.args.get('url', ''), 'accepted': True})


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
