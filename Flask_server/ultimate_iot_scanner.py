#!/usr/bin/env python3
"""
Ultimate IoT Scanner - Comprehensive Network Discovery and Security Assessment Tool
Uses all specified imports for maximum functionality and performance
"""

import nmap
import socket
import json
import re
import subprocess
import platform
import requests
import threading
import time
from datetime import datetime
from flask import Flask, jsonify, request
from flask_cors import CORS
import netifaces
import scapy.all as scapy
import ipaddress

app = Flask(__name__)
CORS(app)

class UltimateIoTScanner:
    def __init__(self):
        self.nm = nmap.PortScanner()
        self.scan_results = {}
        self.active_threads = []
        self.max_threads = 50
        self.device_database = self._load_device_database()
        
    def _load_device_database(self):
        """Load comprehensive device fingerprint database"""
        return {
            'iot_devices': {
                'Raspberry Pi': {
                    'mac_prefixes': ['b8:27:eb', 'dc:a6:32'],
                    'ports': [22, 80, 443],
                    'services': ['ssh', 'http', 'https'],
                    'signatures': ['raspbian', 'raspberry', 'pi']
                },
                'ESP8266/ESP32': {
                    'mac_prefixes': ['e4:5f:01', '24:6f:28', '30:ae:a4'],
                    'ports': [80, 443, 8080],
                    'services': ['esphttpd', 'arduino'],
                    'signatures': ['esp8266', 'esp32', 'nodemcu']
                },
                'Amazon Echo': {
                    'mac_prefixes': ['00:1a:79', 'f4:f5:d8'],
                    'ports': [80, 443, 4070],
                    'services': ['amazon', 'alexa'],
                    'signatures': ['amazon', 'echo', 'alexa']
                },
                'Google Home': {
                    'mac_prefixes': ['18:74:2e', '54:60:09'],
                    'ports': [80, 443, 8008, 8009],
                    'services': ['google', 'cast'],
                    'signatures': ['google', 'home', 'nest']
                },
                'Philips Hue': {
                    'mac_prefixes': ['00:1e:58', '00:17:88'],
                    'ports': [80, 443],
                    'services': ['philips', 'hue'],
                    'signatures': ['philips', 'hue']
                }
            },
            'vulnerability_signatures': {
                'default_creds': {
                    'ports': [21, 22, 23, 80, 443, 8080],
                    'services': ['telnet', 'ftp', 'ssh', 'http']
                },
                'outdated_services': {
                    'ssh': ['OpenSSH_7.', 'OpenSSH_6.'],
                    'http': ['Apache/2.2.', 'nginx/1.6.']
                }
            }
        }
    
    def get_network_interfaces(self):
        """Get all network interfaces and their configurations"""
        interfaces = {}
        try:
            for interface in netifaces.interfaces():
                addrs = netifaces.ifaddresses(interface)
                interfaces[interface] = {
                    'ipv4': addrs.get(netifaces.AF_INET, []),
                    'ipv6': addrs.get(netifaces.AF_INET6, []),
                    'mac': addrs.get(netifaces.AF_LINK, [])
                }
        except Exception as e:
            interfaces['error'] = str(e)
        return interfaces
    
    def arp_scan(self, ip_range):
        """Perform ARP scan to discover devices on network"""
        devices = []
        try:
            # Create ARP request
            arp_request = scapy.ARP(pdst=ip_range)
            broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast/arp_request
            
            # Send and receive packets
            answered_list = scapy.srp(arp_request_broadcast, timeout=2, verbose=False)[0]
            
            for element in answered_list:
                device = {
                    'ip': element[1].psrc,
                    'mac': element[1].hwsrc,
                    'vendor': self._get_vendor_from_mac(element[1].hwsrc),
                    'discovery_method': 'arp_scan'
                }
                devices.append(device)
                
        except Exception as e:
            devices.append({'error': str(e)})
        
        return devices
    
    def icmp_scan(self, ip_range):
        """Perform ICMP ping sweep"""
        devices = []
        try:
            network = ipaddress.ip_network(ip_range, strict=False)
            
            def ping_device(ip):
                try:
                    param = "-n" if platform.system().lower() == "windows" else "-c"
                    command = ["ping", param, "1", str(ip)]
                    result = subprocess.run(command, capture_output=True, text=True, timeout=2)
                    
                    if result.returncode == 0:
                        return {
                            'ip': str(ip),
                            'status': 'alive',
                            'discovery_method': 'icmp_ping'
                        }
                except:
                    return None
            
            # Threaded ping sweep
            threads = []
            for ip in network.hosts():
                if len(threads) >= self.max_threads:
                    for t in threads:
                        t.join()
                    threads = []
                
                thread = threading.Thread(target=lambda ip=ip: devices.append(ping_device(ip)) if ping_device(ip) else None)
                thread.start()
                threads.append(thread)
            
            # Wait for remaining threads
            for thread in threads:
                thread.join()
                
        except Exception as e:
            devices.append({'error': str(e)})
        
        return [d for d in devices if d is not None]
    
    def _get_vendor_from_mac(self, mac):
        """Get vendor information from MAC address"""
        mac_prefix = mac[:8].upper()
        for device_type, info in self.device_database['iot_devices'].items():
            if mac_prefix in [prefix.upper() for prefix in info['mac_prefixes']]:
                return device_type
        return "Unknown"
    
    def port_scan(self, target, ports="1-1000"):
        """Perform detailed port scan with service detection"""
        try:
            scan_args = f'-sS -sV -O -p {ports} --script=banner,http-headers,ssl-cert'
            self.nm.scan(target, arguments=scan_args)
            
            results = {}
            for host in self.nm.all_hosts():
                results[host] = {
                    'hostname': self.nm[host].hostname(),
                    'state': self.nm[host].state(),
                    'os_info': self.get_os_info(host),
                    'open_ports': [],
                    'services': []
                }
                
                if 'tcp' in self.nm[host]:
                    for port in self.nm[host]['tcp']:
                        port_info = self.nm[host]['tcp'][port]
                        results[host]['open_ports'].append({
                            'port': port,
                            'state': port_info['state'],
                            'service': port_info['name'],
                            'product': port_info.get('product', ''),
                            'version': port_info.get('version', ''),
                            'extrainfo': port_info.get('extrainfo', '')
                        })
            
            return results
            
        except Exception as e:
            return {'error': str(e)}
    
    def get_os_info(self, host):
        """Get detailed OS information"""
        try:
            if 'osmatch' in self.nm[host] and self.nm[host]['osmatch']:
                os_match = self.nm[host]['osmatch'][0]
                return {
                    'name': os_match['name'],
                    'accuracy': os_match['accuracy'],
                    'osclass': os_match.get('osclass', [{}])[0] if os_match.get('osclass') else {}
                }
        except:
            pass
        return None
    
    def http_probe(self, target):
        """Probe HTTP/HTTPS services for IoT web interfaces"""
        results = []
        common_ports = [80, 443, 8080, 8443, 8008, 8009]
        
        def probe_port(port):
            protocols = ['http', 'https'] if port in [443, 8443] else ['http']
            for protocol in protocols:
                url = f"{protocol}://{target}:{port}"
                try:
                    response = requests.get(url, timeout=3, verify=False)
                    server_header = response.headers.get('Server', '')
                    title = re.search(r'<title[^>]*>([^<]+)</title>', response.text, re.IGNORECASE)
                    
                    result = {
                        'url': url,
                        'status_code': response.status_code,
                        'server': server_header,
                        'title': title.group(1) if title else 'No title',
                        'content_length': len(response.text),
                        'headers': dict(response.headers)
                    }
                    
                    # Check for IoT device signatures
                    content_lower = response.text.lower()
                    for device_type, signatures in self.device_database['iot_devices'].items():
                        if any(sig in content_lower for sig in signatures['signatures']):
                            result['device_type'] = device_type
                            break
                    
                    results.append(result)
                    
                except requests.RequestException:
                    continue
        
        # Threaded probing
        threads = []
        for port in common_ports:
            if len(threads) >= 10:
                for t in threads:
                    t.join()
                threads = []
            
            thread = threading.Thread(target=probe_port, args=(port,))
            thread.start()
            threads.append(thread)
        
        for thread in threads:
            thread.join()
        
        return results
    
    def vulnerability_scan(self, target):
        """Perform vulnerability assessment"""
        vulnerabilities = []
        
        # Port scan for vulnerability assessment
        port_results = self.port_scan(target, "1-10000")
        
        for host, info in port_results.items():
            if host == 'error':
                continue
                
            for port_info in info.get('open_ports', []):
                port = port_info['port']
                service = port_info['service']
                version = port_info.get('version', '')
                
                # Check for default credentials
                if port in [21, 22, 23, 80, 443, 8080]:
                    vulnerabilities.append({
                        'type': 'default_credentials',
                        'severity': 'high',
                        'port': port,
                        'service': service,
                        'description': f"Check for default credentials on {service} service"
                    })
                
                # Check for outdated services
                if service == 'ssh' and version.startswith('OpenSSH_7.'):
                    vulnerabilities.append({
                        'type': 'outdated_service',
                        'severity': 'medium',
                        'port': port,
                        'service': service,
                        'description': 'Outdated SSH version detected'
                    })
                
                # Check for web vulnerabilities
                if service in ['http', 'https']:
                    vulns = self._check_web_vulnerabilities(host, port)
                    vulnerabilities.extend(vulns)
        
        return vulnerabilities
    
    def _check_web_vulnerabilities(self, host, port):
        """Check for web-based vulnerabilities"""
        vulnerabilities = []
        
        try:
            url = f"http://{host}:{port}"
            response = requests.get(url, timeout=3)
            
            # Check for common paths
            common_paths = ['/admin', '/config', '/setup', '/login']
            for path in common_paths:
                try:
                    path_response = requests.get(f"{url}{path}", timeout=2)
                    if path_response.status_code == 200:
                        vulnerabilities.append({
                            'type': 'exposed_admin_interface',
                            'severity': 'high',
                            'port': port,
                            'path': path,
                            'description': f"Admin interface exposed at {path}"
                        })
                except:
                    continue
                    
        except:
            pass
        
        return vulnerabilities
    
    def comprehensive_scan(self, target_range):
        """Perform comprehensive scan using all methods"""
        results = {
            'scan_id': f"scan_{int(time.time())}",
            'scan_time': datetime.now().isoformat(),
            'target_range': target_range,
            'network_interfaces': self.get_network_interfaces(),
            'discovery': {},
            'detailed_scan': {},
            'vulnerabilities': {}
        }
        
        # Phase 1: Network Discovery
        print(f"[{datetime.now()}] Starting network discovery...")
        results['discovery']['arp_scan'] = self.arp_scan(target_range)
        results['discovery']['icmp_scan'] = self.icmp_scan(target_range)
        
        # Phase 2: Detailed Scanning
        print(f"[{datetime.now()}] Starting detailed scanning...")
        all_ips = set()
        for method in results['discovery'].values():
            for device in method:
                if 'ip' in device:
                    all_ips.add(device['ip'])
        
        for ip in all_ips:
            results['detailed_scan'][ip] = {
                'port_scan': self.port_scan(ip),
                'http_probe': self.http_probe(ip),
                'vulnerability_scan': self.vulnerability_scan(ip)
            }
        
        # Phase 3: Consolidate results
        results['summary'] = self._generate_summary(results)
        
        return results
    
    def _generate_summary(self, results):
        """Generate summary of scan results"""
        total_devices = len(results['detailed_scan'])
        iot_devices = 0
        vulnerabilities = 0
        
        for ip, scan_data in results['detailed_scan'].items():
            if 'vulnerability_scan' in scan_data:
                vulnerabilities += len(scan_data['vulnerability_scan'])
        
        return {
            'total_devices': total_devices,
            'vulnerabilities_found': vulnerabilities,
            'scan_duration': 'calculated',
            'risk_level': 'medium' if vulnerabilities > 0 else 'low'
        }

# Initialize scanner
scanner = UltimateIoTScanner()

@app.route("/")
def home():
    return jsonify({
        "message": "Ultimate IoT Scanner API",
        "version": "2.0.0",
        "features": [
            "ARP network discovery",
            "ICMP ping sweep",
            "Multi-threaded port scanning",
            "HTTP/HTTPS service probing",
            "Device fingerprinting",
            "Vulnerability assessment",
            "MAC vendor identification",
            "Network interface enumeration"
        ],
        "endpoints": {
            "/scan/comprehensive": "POST - Run comprehensive scan",
            "/scan/arp": "POST - ARP network discovery",
            "/scan/icmp": "POST - ICMP ping sweep",
            "/scan/ports": "POST - Port scan",
            "/scan/http": "POST - HTTP service probe",
            "/interfaces": "GET - Network interfaces",
            "/info": "GET - API information"
        }
    })

@app.route("/scan/comprehensive", methods=["POST"])
def comprehensive_scan():
    data = request.json
    target_range = data.get("target", "192.168.1.0/24")
    
    results = scanner.comprehensive_scan(target_range)
    return jsonify(results)

@app.route("/scan/arp", methods=["POST"])
def arp_scan():
    data = request.json
    target_range = data.get("target", "192.168.1.0/24")
    
    results = scanner.arp_scan(target_range)
    return jsonify({"arp_devices": results})

@app.route("/scan/icmp", methods=["POST"])
def icmp_scan():
    data = request.json
    target_range = data.get("target", "192.168.1.0/24")
    
    results = scanner.icmp_scan(target_range)
    return jsonify({"icmp_devices": results})

@app.route("/scan/ports", methods=["POST"])
def port_scan():
    data = request.json
    target = data.get("target")
    ports = data.get("ports", "1-1000")
    
    if not target:
        return jsonify({"error": "Target IP is required"}), 400
    
    results = scanner.port_scan(target, ports)
    return jsonify(results)

@app.route("/scan/http", methods=["POST"])
def http_probe():
    data = request.json
    target = data.get("target")
    
    if not target:
        return jsonify({"error": "Target IP is required"}), 400
    
    results = scanner.http_probe(target)
    return jsonify({"http_services": results})

@app.route("/interfaces", methods=["GET"])
def get_interfaces():
    results = scanner.get_network_interfaces()
    return jsonify({"interfaces": results})

@app.route("/info", methods=["GET"])
def info():
    return jsonify({
        "version": "2.0.0",
        "description": "Ultimate IoT Scanner with comprehensive network discovery",
        "capabilities": [
            "ARP scanning",
            "ICMP ping sweep",
            "Multi-threaded port scanning",
            "HTTP/HTTPS service discovery",
            "Device fingerprinting",
            "Vulnerability assessment",
            "MAC address vendor identification"
        ]
    })

if __name__ == "__main__":
    app.run(debug=True, host='0.0.0.0', port=5001)
