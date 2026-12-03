from flask import Flask, jsonify, request
from flask_waf import WAF


app = Flask(__name__)
WAF(app, config={'owasp_top10': True})


@app.route('/api/items', methods=['POST'])
def create_item():
    payload = request.get_json()
    if not isinstance(payload, dict) or not isinstance(payload.get('name'), str):
        return jsonify({'error': 'JSON object with a string name is required'}), 400
    return jsonify({'created': True, 'name': payload['name']}), 201


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
