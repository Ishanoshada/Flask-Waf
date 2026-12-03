import json

class WAFConfig:
    def __init__(self):
        self.max_request_size = 1024 * 1024  # 1 MB
        self.allowed_content_types = [
            'application/x-www-form-urlencoded',
            'application/json',
            'multipart/form-data'
        ]
        self.max_url_length = 2083  # Common max URL length
        self.max_query_params = 100
        self.max_headers = 100
        self.required_headers = ['Host', 'User-Agent']
        self.security_headers = {
            'X-Frame-Options': 'SAMEORIGIN',
            'X-XSS-Protection': '1; mode=block',
            'X-Content-Type-Options': 'nosniff',
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
            'Referrer-Policy': 'strict-origin-when-cross-origin',
            'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
        }
        self.blocked_countries = []  # List of country codes to block
        self.rate_limit = 100  # Requests per minute
        self.geoip_database_path = 'path/to/geoip/database'
        self.content_security_policy = None
        self.anomaly_detection = {
            'request_threshold': 10,
            'time_window': 60,
        }
        self.route_configs = {}
        self.owasp_top10 = False

    def load_from_file(self, config_file):
        with open(config_file, 'r') as f:
            config_data = json.load(f)
        
        for key, value in config_data.items():
            if hasattr(self, key):
                if key == 'security_headers':
                    if not isinstance(value, dict):
                        raise TypeError('security_headers must be a mapping')
                    self.security_headers.update(value)
                else:
                    setattr(self, key, value)

    def save_to_file(self, config_file):
        config_data = {key: value for key, value in self.__dict__.items() if not key.startswith('__')}
        with open(config_file, 'w') as f:
            json.dump(config_data, f, indent=4)




