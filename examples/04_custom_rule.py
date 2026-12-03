from flask import Flask, jsonify
from flask_waf import Rule, WAF


app = Flask(__name__)
waf = WAF(app)
waf.rule_engine.add_rule(
    Rule(
        name='Blocked demo term',
        pattern=r'\bblocked-demo-term\b',
        locations=['params', 'form', 'json'],
        severity='medium',
        description='Demonstrates a project-specific request rule.',
    )
)


@app.route('/')
def index():
    return jsonify({'message': 'Try /search?q=ordinary-text'})


@app.route('/search')
def search():
    return jsonify({'result': 'Request accepted'})


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
