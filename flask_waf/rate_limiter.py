import hashlib
import time
from abc import ABC, abstractmethod
from threading import Lock
from uuid import uuid4


class RateLimiterBackend(ABC):
    @abstractmethod
    def is_rate_limited(self, key, limit, window, namespace):
        """Return whether key exceeded limit within the window."""


class InMemoryRateLimiterBackend(RateLimiterBackend):
    def __init__(self):
        self.requests = {}
        self._lock = Lock()

    def is_rate_limited(self, key, limit, window, namespace):
        current_time = time.monotonic()
        bucket_key = (namespace, str(key))
        with self._lock:
            request_times = [
                timestamp
                for timestamp in self.requests.get(bucket_key, [])
                if current_time - timestamp <= window
            ]
            if len(request_times) >= limit:
                self.requests[bucket_key] = request_times
                return True

            request_times.append(current_time)
            self.requests[bucket_key] = request_times
            return False


class RedisRateLimiterBackend(RateLimiterBackend):
    _SLIDING_WINDOW_SCRIPT = """
local redis_time = redis.call('TIME')
local now = tonumber(redis_time[1]) * 1000 + math.floor(tonumber(redis_time[2]) / 1000)
local window = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
if redis.call('ZCARD', KEYS[1]) >= limit then
    return 1
end
redis.call('ZADD', KEYS[1], now, ARGV[3])
redis.call('PEXPIRE', KEYS[1], window)
return 0
"""

    def __init__(self, redis_client, key_prefix='flask-waf:ratelimit'):
        if not callable(getattr(redis_client, 'eval', None)):
            raise TypeError('redis_client must provide an eval method')
        self.redis_client = redis_client
        self.key_prefix = key_prefix

    def is_rate_limited(self, key, limit, window, namespace):
        window_ms = max(1, int(window * 1000))
        namespace_hash = hashlib.sha256(str(namespace).encode()).hexdigest()[:16]
        key_hash = hashlib.sha256(str(key).encode()).hexdigest()
        redis_key = f'{self.key_prefix}:{namespace_hash}:{key_hash}'
        result = self.redis_client.eval(
            self._SLIDING_WINDOW_SCRIPT,
            1,
            redis_key,
            window_ms,
            limit,
            uuid4().hex,
        )
        return bool(result)


class RateLimiter:
    def __init__(self, limit, window, backend=None, namespace='global'):
        if limit <= 0:
            raise ValueError('limit must be greater than zero')
        if window <= 0:
            raise ValueError('window must be greater than zero')
        if not isinstance(namespace, str):
            raise TypeError('namespace must be a string')
        if backend is not None and not isinstance(backend, RateLimiterBackend):
            raise TypeError('backend must be a RateLimiterBackend instance')

        self.limit = limit
        self.window = window
        self.backend = (
            backend if backend is not None else InMemoryRateLimiterBackend()
        )
        self.namespace = namespace

    def is_rate_limited(self, key):
        return self.backend.is_rate_limited(
            key,
            self.limit,
            self.window,
            self.namespace,
        )

    def for_limit(self, limit, window, namespace=None):
        return RateLimiter(
            limit,
            window,
            backend=self.backend,
            namespace=self.namespace if namespace is None else namespace,
        )
