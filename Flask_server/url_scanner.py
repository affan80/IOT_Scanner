import requests
import ssl
import socket
from urllib.parse import urlparse
import json
import logging

logger = logging.getLogger(__name__)

class URLScanner:
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'IoT-Scanner/1.0 (Security Analysis)'
        })
    
    def validate_url(self, url):
        """Validate URL format and structure"""
        try:
            parsed = urlparse(url)
            if not parsed.scheme or not parsed.netloc:
                return False, "Invalid URL format"
            
            if parsed.scheme not in ['http', 'https']:
                return False, "Only HTTP/HTTPS URLs are supported"
            
            return True, "Valid URL"
        except Exception as e:
            return False, str(e)
    
    def check_ssl_certificate(self, hostname, port=443):
        """Check SSL certificate validity"""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    return {
                        'valid': True,
                        'issuer': dict(x[0] for x in cert.get('issuer', [])),
                        'subject': dict(x[0] for x in cert.get('subject', [])),
                        'version': cert.get('version'),
                        'serial_number': cert.get('serialNumber'),
                        'not_before': cert.get('notBefore'),
                        'not_after': cert.get('notAfter')
                    }
        except Exception as e:
            return {
                'valid': False,
                'error': str(e)
            }
    
    def check_security_headers(self, response):
        """Check for security headers in response"""
        headers = response.headers
        security_headers = {
            'strict-transport-security': headers.get('Strict-Transport-Security', 'Not set'),
            'x-frame-options': headers.get('X-Frame-Options', 'Not set'),
            'x-content-type-options': headers.get('X-Content-Type-Options', 'Not set'),
            'x-xss-protection': headers.get('X-XSS-Protection', 'Not set'),
            'content-security-policy': headers.get('Content-Security-Policy', 'Not set'),
            'referrer-policy': headers.get('Referrer-Policy', 'Not set')
        }
        
        # Calculate security score
        score = 0
        max_score = len(security_headers)
        for header, value in security_headers.items():
            if value != 'Not set':
                score += 1
        
        return {
            'headers': security_headers,
            'score': (score / max_score) * 100,
            'missing_headers': [h for h, v in security_headers.items() if v == 'Not set']
        }
    
    def check_redirects(self, url):
        """Check URL redirects and final destination"""
        try:
            response = self.session.get(url, allow_redirects=True, timeout=10)
            redirects = []
            
            if response.history:
                for resp in response.history:
                    redirects.append({
                        'url': resp.url,
                        'status_code': resp.status_code
                    })
            
            return {
                'redirects': redirects,
                'final_url': response.url,
                'redirect_count': len(redirects),
                'status_code': response.status_code
            }
        except Exception as e:
            return {
                'error': str(e),
                'redirect_count': 0
            }
    
    def scan_url(self, url):
        """Main URL scanning function"""
        # Validate URL
        is_valid, message = self.validate_url(url)
        if not is_valid:
            return {
                'error': message,
                'status': 'invalid_url'
            }
        
        parsed = urlparse(url)
        hostname = parsed.netloc
        
        results = {
            'url': url,
            'hostname': hostname,
            'protocol': parsed.scheme,
            'security_analysis': {}
        }
        
        try:
            # Check SSL certificate for HTTPS
            if parsed.scheme == 'https':
                ssl_info = self.check_ssl_certificate(hostname)
                results['ssl_certificate'] = ssl_info
            else:
                results['ssl_certificate'] = {
                    'valid': False,
                    'error': 'HTTP protocol - no SSL certificate'
                }
            
            # Check redirects
            redirect_info = self.check_redirects(url)
            results['redirects'] = redirect_info
            
            # Get main response for security headers
            response = self.session.get(url, timeout=10)
            results['response'] = {
                'status_code': response.status_code,
                'headers': dict(response.headers),
                'content_length': len(response.content),
                'content_type': response.headers.get('Content-Type', 'unknown')
            }
            
            # Check security headers
            security_headers = self.check_security_headers(response)
            results['security_headers'] = security_headers
            
            # Overall security score
            security_score = 0
            factors = 0
            
            # SSL score
            if parsed.scheme == 'https':
                factors += 1
                if results['ssl_certificate'].get('valid'):
                    security_score += 30
            
            # Security headers score
            factors += 1
            security_score += security_headers['score'] * 0.7
            
            # Redirect score (deduct for too many redirects)
            factors += 1
            redirect_penalty = min(redirect_info.get('redirect_count', 0) * 10, 30)
            security_score += max(0, 30 - redirect_penalty)
            
            results['security_score'] = min(100, security_score)
            results['risk_level'] = self.get_risk_level(results['security_score'])
            results['status'] = 'success'
            
            return results
            
        except requests.exceptions.Timeout:
            return {
                'error': 'Request timeout - website took too long to respond',
                'status': 'timeout'
            }
        except requests.exceptions.ConnectionError:
            return {
                'error': 'Connection failed - unable to reach the website',
                'status': 'connection_error'
            }
        except Exception as e:
            return {
                'error': str(e),
                'status': 'scan_error'
            }
    
    def get_risk_level(self, score):
        """Determine risk level based on security score"""
        if score >= 80:
            return 'low'
        elif score >= 50:
            return 'medium'
        else:
            return 'high'
