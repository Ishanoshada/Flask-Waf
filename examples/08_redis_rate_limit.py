import os

from flask import Flask, jsonify
from flask_waf import RedisRateLimiterBackend, WAF


def create_app():
    redis_url = os.environ.get('REDIS_URL')
    if not redis_url:
        raise RuntimeError('Set REDIS_URL to use the Redis rate-limit example.')

    try:
        import redis
    except ImportError as error:
        raise RuntimeError(
            'Install the optional dependency with: pip install "flask-waf[redis]"'
        ) from error

    app = Flask(__name__)
    redis_client = redis.Redis.from_url(redis_url)
    WAF(
        app,
        config={'rate_limit': 60},
        rate_limiter_backend=RedisRateLimiterBackend(redis_client),
    )

    @app.route('/')
    def index():
        return jsonify({'message': 'Rate limits are stored in Redis.'})

    return app


if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5000, debug=False)
