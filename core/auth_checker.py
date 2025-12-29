"""Authentication mechanism checker"""
import re

class AuthChecker:
    """Check authentication mechanisms"""
    
    def __init__(self, target, http_client):
        self.target = target
        self.http_client = http_client
    
    def check_auth_mechanisms(self):
        """Check various authentication mechanisms"""
        findings = []
        
        # Check for HTTPS
        findings.extend(self._check_https())
        
        # Check for password policies
        findings.extend(self._check_password_policy())
        
        # Check for rate limiting
        findings.extend(self._check_rate_limiting())
        
        # Check for account enumeration
        findings.extend(self._check_account_enumeration())
        
        # Check for MFA
        findings.extend(self._check_mfa())
        
        return findings
    
    def _check_https(self):
        """Check if login uses HTTPS"""
        findings = []
        
        if self.target.startswith('http://'):
            findings.append({
                'type': 'insecure_connection',
                'severity': 'critical',
                'description': 'Login page accessible over HTTP (not HTTPS)',
                'recommendation': 'Enforce HTTPS for all authentication pages'
            })
        
        return findings
    
    def _check_password_policy(self):
        """Check password policy indicators"""
        findings = []
        
        response = self.http_client.get(self.target)
        if response:
            html = response.text.lower()
            
            # Check for password requirements
            has_requirements = any(keyword in html for keyword in [
                'password must', 'minimum length', 'at least', 
                'uppercase', 'lowercase', 'special character'
            ])
            
            if not has_requirements:
                findings.append({
                    'type': 'weak_password_policy',
                    'severity': 'high',
                    'description': 'No visible password policy/requirements',
                    'recommendation': 'Implement strong password requirements'
                })
        
        return findings
    
    def _check_rate_limiting(self):
        """Check for rate limiting on login attempts"""
        findings = []
        
        # This is a basic check - full implementation would need actual login testing
        findings.append({
            'type': 'rate_limiting_check',
            'severity': 'info',
            'description': 'Rate limiting should be verified manually',
            'recommendation': 'Implement rate limiting (max 5 attempts/minute)'
        })
        
        return findings
    
    def _check_account_enumeration(self):
        """Check for account enumeration vulnerabilities"""
        findings = []
        
        findings.append({
            'type': 'account_enumeration',
            'severity': 'medium',
            'description': 'Account enumeration should be tested manually',
            'recommendation': 'Use generic error messages for login failures'
        })
        
        return findings
    
    def _check_mfa(self):
        """Check for Multi-Factor Authentication"""
        findings = []
        
        response = self.http_client.get(self.target)
        if response:
            html = response.text.lower()
            
            mfa_indicators = ['two-factor', '2fa', 'multi-factor', 'mfa', 
                            'authenticator', 'verification code', 'otp']
            
            has_mfa = any(indicator in html for indicator in mfa_indicators)
            
            if not has_mfa:
                findings.append({
                    'type': 'missing_mfa',
                    'severity': 'high',
                    'description': 'No Multi-Factor Authentication detected',
                    'recommendation': 'Implement MFA for all user accounts'
                })
        
        return findings
