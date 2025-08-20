"""
Advanced Device Fingerprinting System
Provides multi-vector device identification using behavior analysis and signatures
"""

import socket
import struct
import threading
import time
from typing import Dict, List, Optional, Tuple
from datetime import datetime
import requests
from scapy.all import ARP, Ether, srp, conf
import netifaces

class DeviceFingerprint:
    def __init__(self):
        self.active_fingerprints = {}
        self.fingerprint_cache = {}
        
    def perform_comprehensive_fingerprint(self, target_ip: str, target_mac: str) -> Dict:
        """Perform comprehensive device fingerprinting using multiple vectors"""
        fingerprint = {
            'ip_address': target_ip,
            'mac_address': target_mac,
            'timestamp': datetime.now().isoformat(),
            'vectors': {},
            'confidence': 0,
            'device_type': 'Unknown',
            'details': {}
        }
        
        # Vector 1: MAC Address Analysis
        fingerprint['vectors']['mac_analysis'] = self._analyze_mac_address(target_mac)
        
        # Vector 2: Port Scanning
        fingerprint['vectors']['port_analysis'] = self._analyze_ports(target_ip)
        
        # Vector 3: HTTP Service Discovery
        fingerprint['vectors']['http_analysis'] = self._analyze_http_services(target_ip)
        
        # Vector 4: mDNS/SSDP Discovery
        fingerprint['vectors']['service_discovery'] = self._discover_services(target_ip)
        
        # Vector 5: DHCP Fingerprinting
        fingerprint['vectors']['dhcp_analysis'] = self._analyze_dhcp_fingerprint(target_ip)
        
        # Vector 6: Network Behavior Analysis
        fingerprint['vectors']['behavior_analysis'] = self._analyze_network_behavior(target_ip)
        
        # Calculate overall confidence and device type
        fingerprint = self._calculate_final_fingerprint(fingerprint)
        
        return fingerprint
    
    def _analyze_mac_address(self, mac_address: str) -> Dict:
        """Analyze MAC address for vendor and device type"""
        from device_database import device_db
        
        analysis = {
            'vendor': device_db._get_vendor_from_mac(mac_address),
            'mac_prefix': mac_address[:8].upper(),
            'confidence': 0,
            'details': {}
        }
        
        # Check for known IoT device prefixes
        for category, devices in device_db.device_signatures.items():
            for device_type, info in devices.items():
                if mac_address[:8].upper() in [prefix.upper() for prefix in info.get('mac_prefixes', [])]:
                    analysis['device_category'] = device_type
                    analysis['confidence'] = 80
                    break
        
        return analysis
    
    def _analyze_ports(self, target_ip: str) -> Dict:
        """Analyze open ports for device identification"""
        common_ports = [21, 22, 23, 53, 67, 68, 69, 80, 110, 123, 143, 161, 162, 443, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 8080, 8443, 8888, 9000, 9090, 10000]
        
        open_ports = []
        port_details = {}
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((target_ip, port))
                if result == 0:
                    open_ports.append(port)
                    # Try to get service banner
                    try:
                        sock.send(b'HEAD / HTTP/1.0\r\n\r\n')
                        banner = sock.recv(1024).decode('utf-8', errors='ignore')
                        port_details[port] = banner[:100]
                    except:
                        port_details[port] = 'Connected'
                sock.close()
            except:
                pass
        
        # Threaded port scanning
        threads = []
        for port in common_ports:
            thread = threading.Thread(target=scan_port, args=(port,))
            threads.append(thread)
            thread.start()
        
        for thread in threads:
            thread.join()
        
        # Analyze port patterns
        port_analysis = {
            'open_ports': sorted(open_ports),
            'port_details': port_details,
            'device_suggestions': self._identify_by_port_pattern(open_ports)
        }
        
        return port_analysis
    
    def _identify_by_port_pattern(self, open_ports: List[int]) -> List[Dict]:
        """Identify device type based on port patterns"""
        patterns = [
            {
                'ports': [22, 80, 443],
                'device': 'Linux-based IoT Device',
                'confidence': 75,
                'examples': ['Raspberry Pi', 'Linux Server']
            },
            {
                'ports': [80, 443, 8080],
                'device': 'Web-enabled IoT Device',
                'confidence': 70,
                'examples': ['Smart TV', 'IoT Gateway']
            },
            {
                'ports': [80, 443, 8008, 8009],
                'device': 'Google Cast Device',
                'confidence': 90,
                'examples': ['Chromecast', 'Google Home']
            },
            {
                'ports': [80, 443, 4070],
                'device': 'Amazon Echo Device',
                'confidence': 85,
                'examples': ['Echo Dot', 'Echo Show']
            },
            {
                'ports': [80, 443, 3000, 5000],
                'device': 'Development Board',
                'confidence': 80,
                'examples': ['Raspberry Pi', 'Arduino']
            },
            {
                'ports': [80, 443, 8080, 8443],
                'device': 'Network Appliance',
                'confidence': 75,
                'examples': ['Router', 'NAS', 'Security Camera']
            }
        ]
        
        suggestions = []
        for pattern in patterns:
            if all(port in open_ports for port in pattern['ports'][:2]):
                match_score = len(set(pattern['ports']).intersection(set(open_ports))) / len(pattern['ports'])
                if match_score >= 0.5:
                    suggestions.append({
                        'device': pattern['device'],
                        'confidence': int(pattern['confidence'] * match_score),
                        'examples': pattern['examples'],
                        'matching_ports': list(set(pattern['ports']).intersection(set(open_ports)))
                    })
        
        return suggestions
    
    def _analyze_http_services(self, target_ip: str) -> Dict:
        """Analyze HTTP/HTTPS services for device identification"""
        http_ports = [80, 443, 8080, 8443, 8008, 8009, 3000, 5000, 9000, 9090]
        services = {}
        
        def probe_http(port, protocol='http'):
            try:
                url = f"{protocol}://{target_ip}:{port}"
                response = requests.get(url, timeout=3, verify=False, headers={'User-Agent': 'IoT-Scanner/1.0'})
                
                server = response.headers.get('Server', '')
                title = self._extract_title(response.text)
                
                service_info = {
                    'port': port,
                    'protocol': protocol,
                    'status_code': response.status_code,
                    'server': server,
                    'title': title,
                    'headers': dict(response.headers),
                    'content_length': len(response.text)
                }
                
                # Device identification from HTTP
                device_hints = self._identify_from_http_response(response)
                service_info['device_hints'] = device_hints
                
                services[f"{protocol}_{port}"] = service_info
                
            except Exception as e:
                services[f"{protocol}_{port}"] = {'error': str(e), 'port': port}
        
        # Probe HTTP services
        threads = []
        for port in http_ports:
            for protocol in ['http', 'https'] if port in [443, 8443] else ['http']:
                thread = threading.Thread(target=probe_http, args=(port, protocol))
                threads.append(thread)
                thread.start()
        
        for thread in threads:
            thread.join()
        
        return services
    
    def _extract_title(self, html_content: str) -> str:
        """Extract title from HTML content"""
        import re
        title_match = re.search(r'<title[^>]*>([^<]+)</title>', html_content, re.IGNORECASE)
        return title_match.group(1).strip() if title_match else 'No title'
    
    def _identify_from_http_response(self, response) -> List[Dict]:
        """Identify device from HTTP response characteristics"""
        hints = []
        content = response.text.lower()
        headers = response.headers
        
        # Server header analysis
        server = headers.get('Server', '').lower()
        if 'esp8266' in server:
            hints.append({'device': 'ESP8266', 'confidence': 90, 'source': 'Server header'})
        elif 'amazonwebservice' in server:
            hints.append({'device': 'Amazon Echo', 'confidence': 85, 'source': 'Server header'})
        elif 'google-http-java-client' in server:
            hints.append({'device': 'Google Home', 'confidence': 85, 'source': 'Server header'})
        
        # Title analysis
        title = self._extract_title(response.text).lower()
        if 'raspberry' in title:
            hints.append({'device': 'Raspberry Pi', 'confidence': 80, 'source': 'Title'})
        elif 'octoprint' in title:
            hints.append({'device': 'OctoPrint (3D Printer)', 'confidence': 95, 'source': 'Title'})
        elif 'esp8266' in title or 'nodemcu' in title:
            hints.append({'device': 'ESP8266', 'confidence': 90, 'source': 'Title'})
        
        # Content analysis
        if 'raspbian' in content or 'raspberry' in content:
            hints.append({'device': 'Raspberry Pi', 'confidence': 75, 'source': 'Content'})
        elif 'esp32' in content:
            hints.append({'device': 'ESP32', 'confidence': 85, 'source': 'Content'})
        elif 'alexa' in content:
            hints.append({'device': 'Amazon Echo', 'confidence': 80, 'source': 'Content'})
        
        return hints
    
    def _discover_services(self, target_ip: str) -> Dict:
        """Discover services using mDNS and SSDP"""
        services = {
            'mdns': [],
            'ssdp': [],
            'upnp': []
        }
        
        # mDNS discovery (simplified)
        try:
            import socket
            mdns_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            mdns_socket.settimeout(2)
            mdns_socket.sendto(b'_services._dns-sd._udp.local', (target_ip, 5353))
            services['mdns'] = ['mDNS service discovery attempted']
        except:
            services['mdns'] = ['mDNS discovery failed']
        
        # SSDP discovery (simplified)
        try:
            ssdp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            ssdp_socket.settimeout(2)
            ssdp_message = b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 3\r\nST: ssdp:all\r\n\r\n'
            ssdp_socket.sendto(ssdp_message, ('239.255.255.250', 1900))
            services['ssdp'] = ['SSDP discovery attempted']
        except:
            services['ssdp'] = ['SSDP discovery failed']
        
        return services
    
    def _analyze_dhcp_fingerprint(self, target_ip: str) -> Dict:
        """Analyze DHCP fingerprint for device identification"""
        # This is a placeholder for DHCP fingerprinting
        # In a real implementation, you would capture DHCP traffic
        return {
            'dhcp_fingerprint': 'Not implemented',
            'device_hints': []
        }
    
    def _analyze_network_behavior(self, target_ip: str) -> Dict:
        """Analyze network behavior patterns"""
        # This is a placeholder for network behavior analysis
        return {
            'traffic_patterns': 'Not implemented',
            'protocol_usage': 'Not implemented',
            'behavior_score': 0
        }
    
    def _calculate_final_fingerprint(self, fingerprint: Dict) -> Dict:
        """Calculate final device identification based on all vectors"""
        total_confidence = 0
        max_confidence = 0
        best_device = 'Unknown'
        
        # Analyze all vectors
        vectors = fingerprint['vectors']
        
        # MAC address confidence
        if 'mac_analysis' in vectors:
            mac_conf = vectors['mac_analysis'].get('confidence', 0)
            total_confidence += mac_conf
        
        # Port analysis confidence
        if 'port_analysis' in vectors:
            port_suggestions = vectors['port_analysis'].get('device_suggestions', [])
            if port_suggestions:
                best_port = max(port_suggestions, key=lambda x: x['confidence'])
                total_confidence += best_port['confidence'] * 0.3
        
        # HTTP analysis confidence
        if 'http_analysis' in vectors:
            for service_key, service_info in vectors['http_analysis'].items():
                if 'device_hints' in service_info:
                    for hint in service_info['device_hints']:
                        if hint['confidence'] > max_confidence:
                            max_confidence = hint['confidence']
                            best_device = hint['device']
        
        # Calculate final confidence
        final_confidence = min(total_confidence + max_confidence * 0.5, 100)
        
        fingerprint['confidence'] = int(final_confidence)
        if best_device != 'Unknown':
            fingerprint['device_type'] = best_device
        
        return fingerprint
    
    def get_fingerprint_cache_stats(self) -> Dict:
        """Get fingerprint cache statistics"""
        return {
            'cached_fingerprints': len(self.fingerprint_cache),
            'active_fingerprints': len(self.active_fingerprints)
        }

# Global fingerprint instance
device_fingerprint = DeviceFingerprint()
