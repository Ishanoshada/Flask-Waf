import re
import ipaddress

class ThreatIntelligence:
    def __init__(self):
        self.malicious_ip_ranges = [
            ('192.0.2.0', '192.0.2.255'),  # Example range, replace with actual threat intel
        ]
        self.malicious_patterns = [
            r'malware\.com',
            r'evil\.org',
        ]

    def is_malicious(self, request):
        ip = request.remote_addr
        if ip and self._is_ip_in_range(ip):
            return True

        url = request.url
        user_agent = request.headers.get('User-Agent', '')
        if self._match_patterns(url) or self._match_patterns(user_agent):
            return True

        return False

    def add_malicious_pattern(self, pattern):
        re.compile(pattern)
        self.malicious_patterns.append(pattern)

    def add_malicious_ip_range(self, start, end):
        start_ip = ipaddress.ip_address(start)
        end_ip = ipaddress.ip_address(end)
        if start_ip.version != end_ip.version or start_ip > end_ip:
            raise ValueError('IP range endpoints must be ordered and use the same IP version')
        self.malicious_ip_ranges.append((str(start_ip), str(end_ip)))

    def _is_ip_in_range(self, ip):
        address = ipaddress.ip_address(ip)
        for start, end in self.malicious_ip_ranges:
            start_address = ipaddress.ip_address(start)
            end_address = ipaddress.ip_address(end)
            if address.version == start_address.version and start_address <= address <= end_address:
                return True
        return False

    def _match_patterns(self, text):
        return any(re.search(pattern, text, re.IGNORECASE) for pattern in self.malicious_patterns)




