from flask import Flask
from flask_waf import WAF


app = Flask(__name__)
waf = WAF(app)


@app.route('/')
def index():
    return 'Flask-WAF is active.'


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
