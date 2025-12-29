#!/usr/bin/env python3
"""A07 - Identification and Authentication Failures Scanner"""
import argparse
import sys
from datetime import datetime
from core.scanner import A07Scanner
from core.reporter import Reporter
from utils.colors import Colors

BANNER = """
╔════════════════════════════════════════════════════════════════╗
║    █████╗  ██████╗ ███████╗   ███████╗ ██████╗ █████╗ ███╗   ║
║   ██╔══██╗██╔═████╗╚════██║   ██╔════╝██╔════╝██╔══██╗████╗  ║
║   ███████║██║██╔██║    ██╔╝   ███████╗██║     ███████║██╔██╗ ║
║   ██╔══██║████╔╝██║   ██╔╝    ╚════██║██║     ██╔══██║██║╚██╗║
║   ██║  ██║╚██████╔╝   ██║     ███████║╚██████╗██║  ██║██║ ╚████║
║   ╚═╝  ╚═╝ ╚═════╝    ╚═╝     ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
║                                                                  ║
║         OWASP A07 - Authentication Failures Scanner             ║
║                        Version 1.0                               ║
╚════════════════════════════════════════════════════════════════╝
"""

def parse_args():
    parser = argparse.ArgumentParser(
        description='A07 Authentication Failures Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -u https://example.com
  %(prog)s -u https://example.com -o html
  %(prog)s -u https://example.com -o both -v
        """
    )
    parser.add_argument('-u', '--url', required=True, help='Target URL to scan')
    parser.add_argument('-o', '--output', choices=['json', 'html', 'both'],
                       help='Output report format')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output')
    return parser.parse_args()

def main():
    print(Colors.CYAN + BANNER + Colors.RESET)
    args = parse_args()
    
    try:
        # Run scanner
        scanner = A07Scanner(args.url)
        results = scanner.run()
        
        # Generate reports
        if args.output:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            
            if args.output in ['json', 'both']:
                Reporter.generate_json(results, f'reports/a07_scan_{timestamp}.json')
            
            if args.output in ['html', 'both']:
                Reporter.generate_html(results, f'reports/a07_scan_{timestamp}.html')
        
        # Exit with error code if critical/high issues found
        critical_high = sum(1 for f in results['findings'] 
                          if f.get('severity') in ['critical', 'high'])
        if critical_high > 0:
            sys.exit(1)
        else:
            sys.exit(0)
    
    except KeyboardInterrupt:
        print("\n" + Colors.warning("Scan interrupted by user"))
        sys.exit(130)
    except Exception as e:
        print(Colors.error(f"Error: {str(e)}"))
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)

if __name__ == '__main__':
    main()
