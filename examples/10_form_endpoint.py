from flask import Flask, jsonify, request
from flask_waf import WAF


app = Flask(__name__)
WAF(app)


@app.route('/contact', methods=['POST'])
def contact():
    return jsonify({
        'received': True,
        'name': request.form.get('name', ''),
    })


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
