import nmap
import socket
import json
import re
from datetime import datetime
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

class IoTScanner:
    def __init__(self):
        self.nm = nmap.PortScanner()
        self.iot_signatures = {
            'common_ports': [21, 22, 23, 53, 80, 135, 139, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 8080, 8443],
            'iot_ports': [1883, 8883, 5683, 5684, 8080, 8443, 5683, 5684, 5683, 5684],
            'device_signatures': {
                'Raspberry Pi': ['raspberry', 'pi', 'raspbian'],
                'Arduino': ['arduino', 'yun'],
                'ESP8266': ['esp8266', 'nodemcu'],
                'ESP32': ['esp32'],
                'Amazon Echo': ['amazon', 'echo', 'alexa'],
                'Google Home': ['google', 'home', 'nest'],
                'Philips Hue': ['philips', 'hue'],
                'Samsung SmartThings': ['samsung', 'smartthings'],
                'TP-Link': ['tp-link', 'tplink'],
                'Xiaomi': ['xiaomi', 'mi']
            }
        }
    
    def scan_network(self, target_range):
        """Scan network range for IoT devices"""
        try:
            # Scan with OS detection, service detection, and common ports
            scan_args = '-sS -O -sV -p T:21,22,23,53,80,135,139,443,445,993,995,1723,3306,3389,5432,5900,8080,8443,1883,8883,5683,5684'
            self.nm.scan(target_range, arguments=scan_args)
            
            devices = []
            for host in self.nm.all_hosts():
                device_info = self.analyze_device(host)
                if device_info:
                    devices.append(device_info)
            
            return {
                'scan_time': datetime.now().isoformat(),
                'target_range': target_range,
                'devices_found': len(devices),
                'devices': devices
            }
        except Exception as e:
            return {'error': str(e)}
    
    def analyze_device(self, host):
        """Analyze a single host for IoT characteristics"""
        try:
            device = {
                'ip': host,
                'hostname': self.nm[host].hostname() or 'Unknown',
                'state': self.nm[host].state(),
                'os_info': self.get_os_info(host),
                'open_ports': [],
                'services': [],
                'iot_probability': 0,
                'device_type': 'Unknown',
                'vulnerabilities': []
            }
            
            # Get open ports and services
            if 'tcp' in self.nm[host]:
                for port in self.nm[host]['tcp']:
                    port_info = self.nm[host]['tcp'][port]
                    device['open_ports'].append({
                        'port': port,
                        'state': port_info['state'],
                        'service': port_info['name'],
                        'product': port_info.get('product', ''),
                        'version': port_info.get('version', '')
                    })
                    
                    # Check for IoT services
                    service_lower = str(port_info.get('product', '')).lower()
                    for device_type, signatures in self.iot_signatures['device_signatures'].items():
                        if any(sig in service_lower for sig in signatures):
                            device['device_type'] = device_type
                            device['iot_probability'] += 30
            
            # Calculate IoT probability based on ports
            iot_ports_found = [p['port'] for p in device['open_ports'] if p['port'] in self.iot_signatures['iot_ports']]
            device['iot_probability'] += len(iot_ports_found) * 10
            
            # Common IoT device indicators
            if device['hostname'] and any(iot in device['hostname'].lower() for iot in ['pi', 'arduino', 'esp', 'camera', 'sensor']):
                device['iot_probability'] += 20
            
            # Cap probability at 100
            device['iot_probability'] = min(device['iot_probability'], 100)
            
            # Identify vulnerabilities
            device['vulnerabilities'] = self.check_vulnerabilities(device)
            
            return device
            
        except Exception as e:
            return None
    
    def get_os_info(self, host):
        """Get OS information from nmap scan"""
        try:
            if 'osmatch' in self.nm[host]:
                os_matches = self.nm[host]['osmatch']
                if os_matches:
                    return {
                        'name': os_matches[0]['name'],
                        'accuracy': os_matches[0]['accuracy'],
                        'osclass': os_matches[0]['osclass'][0] if os_matches[0].get('osclass') else None
                    }
        except:
            pass
        return None
    
    def check_vulnerabilities(self, device):
        """Check for common IoT vulnerabilities"""
        vulnerabilities = []
        
        # Check for default credentials services
        default_creds_ports = [21, 22, 23, 80, 443, 8080, 8443]
        for port_info in device['open_ports']:
            if port_info['port'] in default_creds_ports:
                vulnerabilities.append({
                    'type': 'default_credentials',
                    'severity': 'high',
                    'description': f"Port {port_info['port']} ({port_info['service']}) may have default credentials",
                    'port': port_info['port']
                })
        
        # Check for outdated services
        for port_info in device['open_ports']:
            if port_info['version'] and re.search(r'(\d+\.\d+)', str(port_info['version'])):
                version = port_info['version']
                # Simple version check - could be enhanced with CVE database
                if any(service in str(port_info['product']).lower() for service in ['telnet', 'ftp', 'ssh']):
                    vulnerabilities.append({
                        'type': 'outdated_service',
                        'severity': 'medium',
                        'description': f"Service {port_info['service']} on port {port_info['port']} may be outdated",
                        'port': port_info['port']
                    })
        
        # Check for unnecessary services
        unnecessary_ports = [23, 135, 139, 445, 1433, 3389]
        for port_info in device['open_ports']:
            if port_info['port'] in unnecessary_ports:
                vulnerabilities.append({
                    'type': 'unnecessary_service',
                    'severity': 'low',
                    'description': f"Unnecessary service {port_info['service']} exposed on port {port_info['port']}",
                    'port': port_info['port']
                })
        
        return vulnerabilities
    
    def scan_single_device(self, ip):
        """Scan a single IP address"""
        return self.scan_network(ip)

# Initialize scanner
scanner = IoTScanner()

@app.route("/")
def home():
    return jsonify({
        "message": "IoT Scanner API",
        "endpoints": {
            "/scan/network": "POST - Scan network range",
            "/scan/device": "POST - Scan single device",
            "/info": "GET - API information"
        }
    })

@app.route("/scan/network", methods=["POST"])
def scan_network():
    data = request.json
    target_range = data.get("target", "192.168.1.0/24")
    
    if not target_range:
        return jsonify({"error": "Target range is required"}), 400
    
    results = scanner.scan_network(target_range)
    return jsonify(results)

@app.route("/scan/device", methods=["POST"])
def scan_device():
    data = request.json
    target_ip = data.get("target")
    
    if not target_ip:
        return jsonify({"error": "Target IP is required"}), 400
    
    results = scanner.scan_single_device(target_ip)
    return jsonify(results)

@app.route("/info", methods=["GET"])
def info():
    return jsonify({
        "version": "1.0.0",
        "description": "IoT Device Scanner using nmap",
        "features": [
            "Network range scanning",
            "IoT device detection",
            "Vulnerability assessment",
            "Service enumeration",
            "OS detection"
        ]
    })

if __name__ == "__main__":
    app.run(debug=True, host='0.0.0.0', port=5000)
