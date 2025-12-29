# A07-Scanner

OWASP A07 - Identification and Authentication Failures Scanner

## 🎯 Overview

A07-Scanner identifies authentication and session management vulnerabilities in web applications, helping detect weaknesses that could allow attackers to compromise user accounts.

## ✨ Features

- 🔍 Login Page Discovery
- 🔐 Authentication Mechanism Analysis
- 🔑 Default Credential Detection
- 🍪 Session Cookie Security Analysis
- 🔄 Password Reset Mechanism Review
- 📊 Multi-Factor Authentication Detection
- 🚨 Rate Limiting Checks
- 📄 Beautiful HTML & JSON Reports

## 🔧 Installation

```bash
# Clone repository
git clone https://github.com/ATHULSAYAND/a07-scanner.git
cd a07-scanner

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

## 📖 Usage

```bash
# Activate virtual environment
source venv/bin/activate

# Basic scan
python3 a07scan.py -u https://example.com

# Generate HTML report
python3 a07scan.py -u https://example.com -o html

# Generate both JSON and HTML
python3 a07scan.py -u https://example.com -o both

# Verbose output
python3 a07scan.py -u https://example.com -o html -v
```

## 🔍 What A07 Detects

### Critical Issues
- HTTP login pages (credentials sent unencrypted)
- Missing MFA/2FA
- Session tokens in URLs
- Insecure cookie flags

### High Severity
- Weak password policies
- Missing rate limiting
- Predictable session tokens
- Vulnerable password reset

### Medium Severity
- Missing HttpOnly flags
- Missing SameSite attributes
- Account enumeration
- Session fixation risks

## 📋 Common Findings

1. **Insecure Connection**: Login over HTTP
2. **Weak Password Policy**: No complexity requirements
3. **Missing MFA**: No two-factor authentication
4. **Session Issues**: Insecure cookie configuration
5. **Password Reset**: Vulnerable token generation

## 📊 Report Features

- Executive dashboard with severity metrics
- Discovered login endpoints
- Detailed vulnerability descriptions
- Actionable remediation steps
- Security checklist for manual verification

## 🛡️ Best Practices Checked

- ✅ HTTPS enforcement
- ✅ Strong password policies
- ✅ Multi-factor authentication
- ✅ Secure session management
- ✅ Rate limiting
- ✅ Account lockout mechanisms
- ✅ Secure password reset flows

## ⚠️ Legal Disclaimer

Only use this tool on systems you own or have explicit permission to test.

## 📜 License

MIT License

## 👨‍💻 Author

ATHULSAYAND

## 🤝 Contributing

Contributions welcome! Please open an issue or PR.

## 📚 Resources

- [OWASP A07:2021](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
