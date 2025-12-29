"""Main A07 scanner"""
from datetime import datetime
from utils.colors import Colors
from utils.http_client import HTTPClient
from core.login_finder import LoginFinder
from core.auth_checker import AuthChecker
from core.credential_tester import CredentialTester
from core.session_analyzer import SessionAnalyzer
from core.password_reset_checker import PasswordResetChecker

class A07Scanner:
    """Main scanner for authentication failures"""
    
    def __init__(self, target):
        self.target = HTTPClient.normalize_url(target)
        self.http_client = HTTPClient()
        self.results = {
            'target': self.target,
            'timestamp': datetime.now().isoformat(),
            'findings': []
        }
    
    def run(self):
        """Run complete authentication scan"""
        print(Colors.header("A07 - Identification & Authentication Failures Scanner"))
        print(Colors.info(f"Target: {self.target}"))
        print(Colors.info(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"))
        print()
        
        if not self._check_target():
            print(Colors.error("Target unreachable!"))
            return self.results
        
        # Find login pages
        print(Colors.info("Searching for login pages..."))
        login_finder = LoginFinder(self.target, self.http_client)
        login_findings = login_finder.find_login_pages()
        self.results['findings'].extend(login_findings)
        self._print_login_pages(login_findings)
        
        # Check authentication mechanisms
        print(Colors.info("Analyzing authentication mechanisms..."))
        auth_checker = AuthChecker(self.target, self.http_client)
        auth_findings = auth_checker.check_auth_mechanisms()
        self.results['findings'].extend(auth_findings)
        self._print_findings(auth_findings, "Authentication")
        
        # Test default credentials
        print(Colors.info("Checking for default credentials..."))
        cred_tester = CredentialTester(self.target, self.http_client)
        cred_findings = cred_tester.test_default_credentials()
        self.results['findings'].extend(cred_findings)
        
        # Analyze session management
        print(Colors.info("Analyzing session management..."))
        session_analyzer = SessionAnalyzer(self.target, self.http_client)
        session_findings = session_analyzer.analyze_session()
        self.results['findings'].extend(session_findings)
        self._print_findings(session_findings, "Session")
        
        # Check password reset
        print(Colors.info("Checking password reset mechanisms..."))
        reset_checker = PasswordResetChecker(self.target, self.http_client)
        reset_findings = reset_checker.check_password_reset()
        self.results['findings'].extend(reset_findings)
        
        print()
        print(Colors.header("Scan Complete"))
        self._print_summary()
        
        return self.results
    
    def _check_target(self):
        """Check if target is reachable"""
        print(Colors.info("Checking target..."))
        response = self.http_client.get(self.target)
        if response:
            print(Colors.success(f"Target reachable (Status: {response.status_code})"))
            return True
        return False
    
    def _print_login_pages(self, findings):
        """Print discovered login pages"""
        login_pages = [f for f in findings if f.get('type') == 'login_page']
        
        if login_pages:
            print(Colors.success(f"Found {len(login_pages)} login page(s):"))
            for page in login_pages:
                print(f"  • {page.get('url')} (Status: {page.get('status')})")
        else:
            print(Colors.warning("No login pages found in common locations"))
        print()
    
    def _print_findings(self, findings, category):
        """Print findings for a category"""
        if findings:
            for finding in findings:
                severity = finding.get('severity', 'info')
                desc = finding.get('description', 'N/A')
                
                if severity == 'critical':
                    print(Colors.critical(f"{category}: {desc}"))
                elif severity == 'high':
                    print(Colors.error(f"{category}: {desc}"))
                elif severity == 'medium':
                    print(Colors.warning(f"{category}: {desc}"))
                else:
                    print(Colors.info(f"{category}: {desc}"))
        print()
    
    def _print_summary(self):
        """Print scan summary"""
        total = len(self.results['findings'])
        critical = sum(1 for f in self.results['findings'] if f.get('severity') == 'critical')
        high = sum(1 for f in self.results['findings'] if f.get('severity') == 'high')
        medium = sum(1 for f in self.results['findings'] if f.get('severity') == 'medium')
        low = sum(1 for f in self.results['findings'] if f.get('severity') == 'low')
        
        print(Colors.info(f"Total Findings: {total}"))
        if critical > 0:
            print(Colors.critical(f"Critical: {critical}"))
        if high > 0:
            print(Colors.error(f"High: {high}"))
        if medium > 0:
            print(Colors.warning(f"Medium: {medium}"))
        if low > 0:
            print(Colors.info(f"Low: {low}"))
        
        if critical > 0 or high > 0:
            print()
            print(Colors.warning("⚠️  CRITICAL ISSUES FOUND! Immediate action required."))
