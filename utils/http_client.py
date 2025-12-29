"""HTTP client wrapper"""
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class HTTPClient:
    def __init__(self, timeout=10, verify_ssl=False):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
    
    def get(self, url, **kwargs):
        try:
            kwargs.setdefault('timeout', self.timeout)
            kwargs.setdefault('verify', self.verify_ssl)
            kwargs.setdefault('allow_redirects', True)
            return self.session.get(url, **kwargs)
        except Exception as e:
            return None
    
    def post(self, url, **kwargs):
        try:
            kwargs.setdefault('timeout', self.timeout)
            kwargs.setdefault('verify', self.verify_ssl)
            return self.session.post(url, **kwargs)
        except:
            return None
    
    def head(self, url, **kwargs):
        try:
            kwargs.setdefault('timeout', self.timeout)
            kwargs.setdefault('verify', self.verify_ssl)
            return self.session.head(url, **kwargs)
        except:
            return None
    
    @staticmethod
    def normalize_url(url):
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        return url.rstrip('/')
