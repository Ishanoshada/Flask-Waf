from flask import Flask, jsonify, request
from flask_waf import WAF


app = Flask(__name__)
WAF(app, config={'max_request_size': 1024 * 1024})


@app.route('/upload', methods=['POST'])
def upload():
    return jsonify({
        'files_received': [file.filename for file in request.files.values()],
        'stored': False,
    })


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
