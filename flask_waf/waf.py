from copy import deepcopy
from threading import Lock

from flask import abort, g, request
from .rules import RuleEngine
from .logging import WAFLogger
from .config import WAFConfig
from .rate_limiter import RateLimiter, RateLimiterBackend
from .session_protection import SessionProtection
from .content_security import ContentSecurityPolicy
from .threat_intelligence import ThreatIntelligence
from .anomaly_detection import AnomalyDetection

class WAF:
    _ROUTE_CONFIG_KEYS = {
        'max_request_size',
        'allowed_content_types',
        'max_url_length',
        'max_query_params',
        'max_headers',
        'required_headers',
        'security_headers',
        'rate_limit',
        'content_security_policy',
        'anomaly_detection',
        'owasp_top10',
    }

    def __init__(
        self,
        app=None,
        config=None,
        config_file=None,
        rate_limiter_backend=None,
    ):
        self.app = app
        self.config = WAFConfig()
        if config_file:
            self.config.load_from_file(config_file)
        if config:
            for key, value in config.items():
                if hasattr(self.config, key):
                    if key == 'security_headers':
                        if not isinstance(value, dict):
                            raise TypeError('security_headers must be a mapping')
                        self.config.security_headers.update(value)
                    else:
                        setattr(self.config, key, value)
        if rate_limiter_backend is not None and not isinstance(
            rate_limiter_backend,
            RateLimiterBackend,
        ):
            raise TypeError(
                'rate_limiter_backend must be a RateLimiterBackend instance'
            )
        self._validate_route_configs()
        self._validate_security_headers(self.config.security_headers, 'global')
        self.rule_engine = RuleEngine()
        self.logger = WAFLogger()
        self.rate_limiter = RateLimiter(
            self.config.rate_limit,
            60,
            backend=rate_limiter_backend,
        )
        self._route_rate_limiters = {}
        self._route_anomaly_detectors = {}
        self._route_state_lock = Lock()
        self.session_protection = SessionProtection()
        self.csp = ContentSecurityPolicy()
        self.threat_intel = ThreatIntelligence()
        anomaly_config = getattr(self.config, 'anomaly_detection', {})
        self.anomaly_detection = AnomalyDetection(
            threshold=anomaly_config.get('request_threshold', 10),
            time_window=anomaly_config.get('time_window', 60),
        )
        csp_config = getattr(self.config, 'content_security_policy', None)
        if csp_config is not None:
            self.csp.policies = {
                directive: list(sources)
                for directive, sources in csp_config.items()
            }
        
        if app is not None:
            self.init_app(app)

    def _validate_route_configs(self):
        if not isinstance(self.config.route_configs, dict):
            raise TypeError('route_configs must be a mapping of exact paths to config mappings')

        for path, overrides in self.config.route_configs.items():
            if not isinstance(path, str) or not path.startswith('/'):
                raise ValueError('route config keys must be absolute URL paths')
            if not isinstance(overrides, dict):
                raise TypeError(f'route config for {path!r} must be a mapping')

            unsupported = set(overrides) - self._ROUTE_CONFIG_KEYS
            if unsupported:
                keys = ', '.join(sorted(unsupported))
                raise ValueError(f'unsupported route config key(s) for {path!r}: {keys}')
            for key in ('anomaly_detection', 'content_security_policy'):
                if key in overrides and not isinstance(overrides[key], dict):
                    raise TypeError(f'{key} for route {path!r} must be a mapping')
            if 'security_headers' in overrides:
                self._validate_security_headers(
                    overrides['security_headers'],
                    f'route {path!r}',
                )
            if 'owasp_top10' in overrides and not isinstance(overrides['owasp_top10'], bool):
                raise TypeError(f'owasp_top10 for route {path!r} must be a boolean')

    @staticmethod
    def _validate_security_headers(headers, scope):
        if not isinstance(headers, dict):
            raise TypeError(f'security_headers for {scope} must be a mapping')
        for name, value in headers.items():
            if not isinstance(name, str) or not name:
                raise TypeError(f'security header names for {scope} must be strings')
            if name.lower() == 'content-security-policy':
                raise ValueError(
                    'configure Content-Security-Policy with content_security_policy'
                )
            if value is not None and not isinstance(value, str):
                raise TypeError(
                    f'security header values for {scope} must be strings or None'
                )

    def _get_request_config(self):
        config_cache = g.setdefault('_flask_waf_config_cache', {})
        cache_key = id(self)
        if cache_key in config_cache:
            return config_cache[cache_key]

        overrides = self.config.route_configs.get(request.path)
        if not overrides:
            config_cache[cache_key] = self.config
            return self.config

        route_config = deepcopy(self.config)
        for key, value in overrides.items():
            global_value = getattr(self.config, key)
            if key == 'content_security_policy' and global_value is None:
                global_value = ContentSecurityPolicy().policies

            if isinstance(global_value, dict) and isinstance(value, dict):
                merged_value = deepcopy(global_value)
                merged_value.update(deepcopy(value))
                value = merged_value
            else:
                value = deepcopy(value)
            setattr(route_config, key, value)

        config_cache[cache_key] = route_config
        return route_config

    def init_app(self, app):
        app.before_request(self.check_request)
        app.after_request(self.add_security_headers)

    def check_request(self):
        # Basic checks
        self._check_request_size()
        self._check_content_type()
        self._check_url_length()
        self._check_query_params()
        self._check_headers()
        self._check_rate_limit()
        self._check_rules()
        # Advanced checks
        self._check_threat_intelligence()
        self._check_anomalies()

    def _check_rules(self):
        config = self._get_request_config()
        violations = self.rule_engine.check_request(
            request,
            include_builtin=config.owasp_top10,
        )
        if violations:
            self.logger.log_violations(request, violations)
            abort(403, description="Request blocked by security rule")

    def _check_request_size(self):
        if int(request.headers.get('Content-Length', 0)) > self._get_request_config().max_request_size:
            self.logger.log_blocked_request(request, "Payload too large")
            abort(413, description="Payload too large")

    def _check_content_type(self):
        if (
            request.content_length
            and request.mimetype not in self._get_request_config().allowed_content_types
        ):
            self.logger.log_blocked_request(request, "Unsupported content type")
            abort(415, description="Unsupported content type")

    def _check_url_length(self):
        if len(request.url) > self._get_request_config().max_url_length:
            self.logger.log_blocked_request(request, "URI too long")
            abort(414, description="URI too long")

    def _check_query_params(self):
        if len(request.args) > self._get_request_config().max_query_params:
            self.logger.log_blocked_request(request, "Too many query parameters")
            abort(400, description="Too many query parameters")

    def _check_headers(self):
        config = self._get_request_config()
        if len(request.headers) > config.max_headers:
            self.logger.log_blocked_request(request, "Too many headers")
            abort(400, description="Too many headers")

        for header in config.required_headers:
            if header not in request.headers:
                self.logger.log_blocked_request(request, f"Missing required header: {header}")
                abort(400, description=f"Missing required header: {header}")

    def _check_rate_limit(self):
        limiter = self.rate_limiter
        route_overrides = self.config.route_configs.get(request.path, {})
        if 'rate_limit' in route_overrides:
            config = self._get_request_config()
            with self._route_state_lock:
                cached = self._route_rate_limiters.get(request.path)
                if cached is None or cached[0] != config.rate_limit:
                    cached = (
                        config.rate_limit,
                        self.rate_limiter.for_limit(
                            config.rate_limit,
                            60,
                            namespace=f'route:{request.path}',
                        ),
                    )
                    self._route_rate_limiters[request.path] = cached
                limiter = cached[1]

        if limiter.is_rate_limited(request.remote_addr):
            self.logger.log_blocked_request(request, "Rate limit exceeded")
            abort(429, description="Too many requests")

    def _check_threat_intelligence(self):
        if self.threat_intel.is_malicious(request):
            self.logger.log_blocked_request(request, "Threat intelligence match")
            abort(403, description="Request blocked by threat intelligence")

    def _check_anomalies(self):
        detector = self.anomaly_detection
        route_overrides = self.config.route_configs.get(request.path, {})
        if 'anomaly_detection' in route_overrides:
            config = self._get_request_config()
            with self._route_state_lock:
                detector = self._route_anomaly_detectors.get(request.path)
                if detector is None:
                    detector = AnomalyDetection(
                        threshold=config.anomaly_detection.get('request_threshold', 10),
                        time_window=config.anomaly_detection.get('time_window', 60),
                    )
                    self._route_anomaly_detectors[request.path] = detector
        if detector.is_anomalous(request):
            self.logger.log_blocked_request(request, "Anomalous behavior detected")
            abort(403, description="Request blocked due to anomalous behavior")

    def add_security_headers(self, response):
        config = self._get_request_config()
        for name, value in config.security_headers.items():
            if value is None:
                response.headers.pop(name, None)
            elif name.lower() == 'strict-transport-security' and not request.is_secure:
                response.headers.pop(name, None)
            else:
                response.headers[name] = value

        if config.content_security_policy is None:
            csp_header = self.csp.generate_csp_header()
        else:
            csp = ContentSecurityPolicy()
            csp.policies = config.content_security_policy
            csp_header = csp.generate_csp_header()
        response.headers['Content-Security-Policy'] = csp_header

        return response




