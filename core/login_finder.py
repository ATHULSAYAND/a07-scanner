"""Login page finder module"""
from bs4 import BeautifulSoup
import re

class LoginFinder:
    """Find login pages and forms"""
    
    COMMON_LOGIN_PATHS = [
        '/login', '/login.php', '/login.html', '/signin', '/sign-in',
        '/admin', '/admin/login', '/administrator', '/admin.php',
        '/user/login', '/auth/login', '/account/login',
        '/wp-login.php', '/wp-admin',
        '/administrator/index.php',
        '/login.aspx', '/Account/Login',
        '/portal/login', '/cp/login', '/panel/login',
        '/members/login', '/user', '/auth',
    ]
    
    def __init__(self, target, http_client):
        self.target = target
        self.http_client = http_client
        self.login_pages = []
    
    def find_login_pages(self):
        """Find login pages"""
        findings = []
        
        # Check common paths
        for path in self.COMMON_LOGIN_PATHS:
            url = self.target + path
            response = self.http_client.get(url)
            
            if response and response.status_code in [200, 401, 403]:
                if self._is_login_page(response.text):
                    findings.append({
                        'type': 'login_page',
                        'url': url,
                        'status': response.status_code,
                        'description': f'Login page found: {path}'
                    })
                    self.login_pages.append(url)
        
        # Search main page for login forms
        main_response = self.http_client.get(self.target)
        if main_response:
            forms = self._find_login_forms(main_response.text, self.target)
            findings.extend(forms)
        
        return findings
    
    def _is_login_page(self, html):
        """Check if page is a login page"""
        indicators = [
            'password', 'username', 'email', 'login', 'signin',
            'user_login', 'user_pass', 'log-in', 'sign-in'
        ]
        
        html_lower = html.lower()
        return any(indicator in html_lower for indicator in indicators)
    
    def _find_login_forms(self, html, base_url):
        """Find login forms in HTML"""
        findings = []
        
        try:
            soup = BeautifulSoup(html, 'html.parser')
            forms = soup.find_all('form')
            
            for form in forms:
                if self._is_login_form(form):
                    action = form.get('action', '')
                    method = form.get('method', 'GET').upper()
                    
                    findings.append({
                        'type': 'login_form',
                        'action': action,
                        'method': method,
                        'base_url': base_url,
                        'description': f'Login form found with method {method}'
                    })
        except:
            pass
        
        return findings
    
    def _is_login_form(self, form):
        """Check if form is a login form"""
        form_text = str(form).lower()
        
        has_password = form.find('input', {'type': 'password'})
        has_username = (
            form.find('input', {'name': re.compile(r'(user|email|login)', re.I)}) or
            form.find('input', {'type': 'text'})
        )
        
        return has_password and has_username
