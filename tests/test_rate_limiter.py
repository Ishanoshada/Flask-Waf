from flask import Flask

from flask_waf import (
    InMemoryRateLimiterBackend,
    RateLimiter,
    RedisRateLimiterBackend,
    WAF,
)


class FakeRedis:
    def __init__(self, results=None):
        self.results = list(results or [])
        self.calls = []

    def eval(self, *args):
        self.calls.append(args)
        return self.results.pop(0)


def test_in_memory_backend_shares_state_with_route_namespaces():
    backend = InMemoryRateLimiterBackend()
    global_limiter = RateLimiter(1, 60, backend=backend)
    route_limiter = global_limiter.for_limit(
        1,
        60,
        namespace='route:/private',
    )

    assert global_limiter.is_rate_limited('client') is False
    assert global_limiter.is_rate_limited('client') is True
    assert route_limiter.is_rate_limited('client') is False
    assert route_limiter.is_rate_limited('client') is True


def test_redis_backend_uses_atomic_sliding_window_and_separate_namespaces():
    redis_client = FakeRedis([0, 1])
    backend = RedisRateLimiterBackend(redis_client)
    limiter = RateLimiter(2, 30, backend=backend)
    route_limiter = limiter.for_limit(
        1,
        10,
        namespace='route:/private',
    )

    assert limiter.is_rate_limited('192.0.2.10') is False
    assert route_limiter.is_rate_limited('192.0.2.10') is True

    global_call, route_call = redis_client.calls
    assert global_call[1] == route_call[1] == 1
    assert global_call[2] != route_call[2]
    assert '192.0.2.10' not in global_call[2]
    assert global_call[3:5] == (30000, 2)
    assert route_call[3:5] == (10000, 1)
    assert 'ZREMRANGEBYSCORE' in global_call[0]
    assert 'ZADD' in global_call[0]
    assert 'PEXPIRE' in global_call[0]


def test_waf_accepts_shared_backend_and_blocks_limited_request(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = Flask(__name__)
    app.add_url_rule('/', 'index', lambda: 'ok')
    redis_backend = RedisRateLimiterBackend(FakeRedis([1]))
    WAF(
        app,
        config={'anomaly_detection': {'request_threshold': 1000}},
        rate_limiter_backend=redis_backend,
    )

    response = app.test_client().get('/')

    assert response.status_code == 429
