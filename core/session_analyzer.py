"""Session management analyzer"""
import re

class SessionAnalyzer:
    """Analyze session management security"""
    
    def __init__(self, target, http_client):
        self.target = target
        self.http_client = http_client
    
    def analyze_session(self):
        """Analyze session management"""
        findings = []
        
        response = self.http_client.get(self.target)
        if not response:
            return findings
        
        # Check cookies
        findings.extend(self._check_cookies(response))
        
        # Check session tokens in URL
        findings.extend(self._check_session_in_url(response))
        
        return findings
    
    def _check_cookies(self, response):
        """Check cookie security"""
        findings = []
        
        cookies = response.cookies
        if not cookies:
            return findings
        
        for cookie in cookies:
            # Check Secure flag
            if not cookie.secure:
                findings.append({
                    'type': 'insecure_cookie',
                    'severity': 'high',
                    'cookie_name': cookie.name,
                    'description': f'Cookie "{cookie.name}" missing Secure flag',
                    'recommendation': 'Set Secure flag on all session cookies'
                })
            
            # Check HttpOnly flag
            if not cookie.has_nonstandard_attr('HttpOnly'):
                findings.append({
                    'type': 'missing_httponly',
                    'severity': 'medium',
                    'cookie_name': cookie.name,
                    'description': f'Cookie "{cookie.name}" missing HttpOnly flag',
                    'recommendation': 'Set HttpOnly flag to prevent XSS attacks'
                })
            
            # Check SameSite attribute
            if not cookie.has_nonstandard_attr('SameSite'):
                findings.append({
                    'type': 'missing_samesite',
                    'severity': 'medium',
                    'cookie_name': cookie.name,
                    'description': f'Cookie "{cookie.name}" missing SameSite attribute',
                    'recommendation': 'Set SameSite attribute to prevent CSRF'
                })
        
        return findings
    
    def _check_session_in_url(self, response):
        """Check if session IDs are exposed in URLs"""
        findings = []
        
        url = response.url
        
        # Common session parameter names
        session_params = ['sessionid', 'session', 'sid', 'token', 'auth']
        
        url_lower = url.lower()
        for param in session_params:
            if param in url_lower:
                findings.append({
                    'type': 'session_in_url',
                    'severity': 'high',
                    'description': f'Possible session identifier in URL: {param}',
                    'recommendation': 'Never pass session IDs in URLs'
                })
        
        return findings
