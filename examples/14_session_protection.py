import os
import secrets

from flask import Flask, abort, jsonify, request, session
from flask_waf import WAF


app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get(
    'FLASK_SECRET_KEY',
    secrets.token_hex(32),
)
waf = WAF(app)
waf.session_protection.secret_key = app.config['SECRET_KEY']


@app.route('/login', methods=['POST'])
def login():
    session['user_id'] = 'demo-user'
    waf.session_protection.set_session_data(request)
    return jsonify({'logged_in': True})


@app.route('/profile')
def profile():
    if not waf.session_protection.validate_session(request):
        abort(401)
    return jsonify({'user_id': session['user_id']})


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
