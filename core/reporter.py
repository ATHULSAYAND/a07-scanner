"""Report generator"""
import json
from datetime import datetime

class Reporter:
    """Generate authentication vulnerability reports"""
    
    @staticmethod
    def generate_json(results, output_file):
        """Generate JSON report"""
        with open(output_file, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n[+] JSON report saved: {output_file}")
    
    @staticmethod
    def generate_html(results, output_file):
        """Generate HTML report"""
        
        # Count findings by severity
        critical = sum(1 for f in results.get('findings', []) if f.get('severity') == 'critical')
        high = sum(1 for f in results.get('findings', []) if f.get('severity') == 'high')
        medium = sum(1 for f in results.get('findings', []) if f.get('severity') == 'medium')
        low = sum(1 for f in results.get('findings', []) if f.get('severity') == 'low')
        info = sum(1 for f in results.get('findings', []) if f.get('severity') == 'info')
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>A07 Authentication Assessment Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f0f2f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 40px; border-radius: 15px; margin-bottom: 30px; box-shadow: 0 10px 30px rgba(0,0,0,0.2); }}
        .header h1 {{ font-size: 2.5em; margin-bottom: 10px; }}
        .header .subtitle {{ font-size: 1.2em; opacity: 0.9; }}
        .meta {{ background: rgba(255,255,255,0.1); padding: 15px; border-radius: 10px; margin-top: 20px; }}
        .meta-item {{ display: inline-block; margin-right: 30px; }}
        
        .dashboard {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .stat-card {{ background: white; padding: 25px; border-radius: 12px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); border-left: 5px solid; transition: transform 0.3s; }}
        .stat-card:hover {{ transform: translateY(-5px); box-shadow: 0 5px 20px rgba(0,0,0,0.15); }}
        .stat-card.critical {{ border-left-color: #e74c3c; }}
        .stat-card.high {{ border-left-color: #e67e22; }}
        .stat-card.medium {{ border-left-color: #f39c12; }}
        .stat-card.low {{ border-left-color: #3498db; }}
        .stat-card.info {{ border-left-color: #95a5a6; }}
        .stat-label {{ color: #7f8c8d; font-size: 0.9em; text-transform: uppercase; margin-bottom: 8px; }}
        .stat-value {{ font-size: 2.5em; font-weight: bold; }}
        
        .section {{ background: white; padding: 30px; border-radius: 12px; margin-bottom: 25px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); }}
        .section-title {{ font-size: 1.8em; color: #2c3e50; margin-bottom: 20px; padding-bottom: 10px; border-bottom: 3px solid #667eea; }}
        
        .finding {{ background: #f8f9fa; border-left: 5px solid; padding: 20px; margin-bottom: 20px; border-radius: 8px; transition: all 0.3s; }}
        .finding:hover {{ box-shadow: 0 5px 15px rgba(0,0,0,0.1); transform: translateX(5px); }}
        .finding.critical {{ border-left-color: #e74c3c; background: #fadbd8; }}
        .finding.high {{ border-left-color: #e67e22; background: #fdebd0; }}
        .finding.medium {{ border-left-color: #f39c12; background: #fcf3cf; }}
        .finding.low {{ border-left-color: #3498db; background: #d6eaf8; }}
        .finding.info {{ border-left-color: #95a5a6; background: #ecf0f1; }}
        
        .finding-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 15px; }}
        .finding-title {{ font-size: 1.3em; font-weight: 600; color: #2c3e50; }}
        .severity-badge {{ padding: 6px 15px; border-radius: 20px; color: white; font-weight: bold; text-transform: uppercase; font-size: 0.75em; }}
        .badge-critical {{ background: #e74c3c; }}
        .badge-high {{ background: #e67e22; }}
        .badge-medium {{ background: #f39c12; }}
        .badge-low {{ background: #3498db; }}
        .badge-info {{ background: #95a5a6; }}
        
        .finding-content {{ color: #555; line-height: 1.8; }}
        .finding-content p {{ margin-bottom: 10px; }}
        .recommendation {{ background: white; padding: 15px; border-radius: 5px; margin-top: 15px; border-left: 3px solid #27ae60; }}
        .recommendation strong {{ color: #27ae60; }}
        
        .checklist {{ background: #fff; padding: 20px; border-radius: 8px; margin-top: 15px; }}
        .checklist-item {{ padding: 10px; margin: 5px 0; background: #f8f9fa; border-radius: 5px; }}
        .checklist-item:before {{ content: "✓"; color: #27ae60; font-weight: bold; margin-right: 10px; }}
        
        .login-pages {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 15px; }}
        .login-card {{ background: #667eea; color: white; padding: 20px; border-radius: 8px; }}
        .login-card .url {{ font-family: monospace; word-break: break-all; }}
        
        .footer {{ text-align: center; margin-top: 40px; padding: 20px; color: #7f8c8d; }}
        .footer a {{ color: #667eea; text-decoration: none; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔐 A07 Authentication Assessment</h1>
            <div class="subtitle">Identification and Authentication Failures Analysis</div>
            <div class="meta">
                <span class="meta-item"><strong>Target:</strong> {results['target']}</span>
                <span class="meta-item"><strong>Scan Date:</strong> {results['timestamp']}</span>
                <span class="meta-item"><strong>Total Findings:</strong> {len(results.get('findings', []))}</span>
            </div>
        </div>
        
        <div class="dashboard">
            <div class="stat-card critical">
                <div class="stat-label">Critical</div>
                <div class="stat-value">{critical}</div>
            </div>
            <div class="stat-card high">
                <div class="stat-label">High</div>
                <div class="stat-value">{high}</div>
            </div>
            <div class="stat-card medium">
                <div class="stat-label">Medium</div>
                <div class="stat-value">{medium}</div>
            </div>
            <div class="stat-card low">
                <div class="stat-label">Low</div>
                <div class="stat-value">{low}</div>
            </div>
            <div class="stat-card info">
                <div class="stat-label">Info</div>
                <div class="stat-value">{info}</div>
            </div>
        </div>
"""
        
        # Login pages section
        login_pages = [f for f in results.get('findings', []) if f.get('type') == 'login_page']
        if login_pages:
            html += """
        <div class="section">
            <h2 class="section-title">🔑 Discovered Login Pages</h2>
            <div class="login-pages">
"""
            for page in login_pages:
                html += f"""
                <div class="login-card">
                    <div class="url">{page.get('url', 'N/A')}</div>
                    <div style="margin-top: 10px; opacity: 0.8;">Status: {page.get('status', 'N/A')}</div>
                </div>
"""
            html += """
            </div>
        </div>
"""
        
        # Findings section
        html += """
        <div class="section">
            <h2 class="section-title">🚨 Security Findings</h2>
"""
        
        if results.get('findings'):
            for i, finding in enumerate(results.get('findings', []), 1):
                if finding.get('type') in ['login_page', 'login_form']:
                    continue
                
                severity = finding.get('severity', 'info')
                html += f"""
            <div class="finding {severity}">
                <div class="finding-header">
                    <div class="finding-title">#{i} - {finding.get('type', 'Unknown').replace('_', ' ').title()}</div>
                    <span class="severity-badge badge-{severity}">{severity.upper()}</span>
                </div>
                <div class="finding-content">
                    <p><strong>Description:</strong> {finding.get('description', 'N/A')}</p>
"""
                
                if finding.get('recommendation'):
                    html += f"""
                    <div class="recommendation">
                        <strong>💡 Recommendation:</strong> {finding.get('recommendation')}
                    </div>
"""
                
                if finding.get('recommendations'):
                    html += """
                    <div class="checklist">
                        <strong>Security Checklist:</strong>
"""
                    for rec in finding.get('recommendations', []):
                        html += f"""
                        <div class="checklist-item">{rec}</div>
"""
                    html += """
                    </div>
"""
                
                if finding.get('checks_needed'):
                    html += """
                    <div class="checklist">
                        <strong>Manual Checks Required:</strong>
"""
                    for check in finding.get('checks_needed', []):
                        html += f"""
                        <div class="checklist-item">{check}</div>
"""
                    html += """
                    </div>
"""
                
                html += """
                </div>
            </div>
"""
        else:
            html += """
            <div class="finding info">
                <p>✅ No major authentication issues detected. However, manual verification is recommended.</p>
            </div>
"""
        
        html += f"""
        </div>
        
        <div class="footer">
            <p><strong>A07-Scanner</strong> - Authentication Security Assessment Tool</p>
            <p>Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            <p>⚠️ Manual verification recommended for complete security assessment</p>
            <p><a href="https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/">Learn more about A07</a></p>
        </div>
    </div>
</body>
</html>
"""
        
        with open(output_file, 'w') as f:
            f.write(html)
        print(f"[+] HTML report saved: {output_file}")
