import eventlet
eventlet.monkey_patch()
import os
import threading
import time
import uuid
from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from scanner import NetworkScanner, TrafficSniffer, WirelessScanner, BluetoothScanner
from firewall_manager import FirewallManager
from database import db, connect_db, disconnect_db, run_async
import asyncio
from dotenv import load_dotenv

load_dotenv()
app = Flask(__name__)

# --- Configuration (env-driven; see server/.env.example) ---
# Development gets a clearly-labelled fallback; production fails fast without a real secret.
FLASK_ENV = os.getenv("FLASK_ENV", "development")
SECRET_KEY = os.getenv("SECRET_KEY", "")
if not SECRET_KEY:
    if FLASK_ENV == "production":
        raise RuntimeError(
            "SECRET_KEY must be set via the environment in production. "
            "See server/.env.example."
        )
    SECRET_KEY = "dev-only-insecure-key-do-not-use-in-production"
app.config['SECRET_KEY'] = SECRET_KEY

# Browser origins allowed to call the API. "*" with supports_credentials=True is unsafe.
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",")
    if origin.strip()
]
CORS(app, resources={r"/*": {"origins": CORS_ORIGINS}}, supports_credentials=True, methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
socketio = SocketIO(app, cors_allowed_origins=CORS_ORIGINS, async_mode='eventlet')

# --- Security foundation (Project 1: auth, RBAC, scopes, audit) ---
# Deny-by-default guard: every /api/* path except /api/health and the auth
# endpoints requires a live session cookie. See docs/RBAC.md.
from security_api import current_identity, register_security  # noqa: E402
# --- Job orchestration foundation (Project 3, issue #17) ---
# Importing job_models registers ScanJob/JobTransition on the shared security
# Base, so register_security's metadata.create_all below also creates the
# durable job tables (jobs survive API/worker restarts). The queue/worker
# (#18) and the REST surface (#20) build on these models.
import job_models  # noqa: F401,E402
app.config["SECURITY_CORS_ORIGINS"] = CORS_ORIGINS
app.config["SECURITY_COOKIE_SECURE"] = FLASK_ENV == "production"
register_security(app)

# --- Tool registry API (Project 2: adapter contract, registry, nmap) ---
# Read-only listing + dry-run validation; job execution arrives in Project 3.
# Must come after register_security (shares the auth guard and audit store).
from tools_api import register_tools  # noqa: E402
register_tools(app)

# --- Job queue + single local worker (Project 3, issue #18) ---
# Durable bounded queue + worker that claims queued jobs, revalidates
# authorisation/scope at execution time and runs registered adapters only.
# The background thread starts only when JOBS_WORKER_AUTOSTART=1 (see
# docs/JOB_LIFECYCLE.md); the REST surface for jobs arrives with #20.
from job_queue import register_job_worker  # noqa: E402
register_job_worker(app)

# --- Job status/history APIs (Project 3, issue #20) ---
# Org-isolated REST surface: create (idempotent), list, detail, lifecycle
# history, cancel, bounded retry. Must come after register_job_worker.
from jobs_api import register_jobs  # noqa: E402
register_jobs(app)

# Initialize Managers. Scanner engines degrade gracefully when their external
# binaries are missing (e.g. nmap) so the API still boots and the dashboard's
# non-scanner routes keep working; scan attempts then log a clear error.
def _init_optional_scanner(factory, label):
    try:
        return factory()
    except Exception as exc:
        print(f"WARNING: {label} unavailable at startup: {exc}")
        return None

network_scanner = _init_optional_scanner(
    NetworkScanner, "NetworkScanner (is the nmap binary installed?)"
)
wireless_scanner = _init_optional_scanner(
    WirelessScanner, "WirelessScanner (macOS-only 'airport' CLI)"
)
bluetooth_scanner = _init_optional_scanner(
    BluetoothScanner, "BluetoothScanner (macOS-only 'system_profiler')"
)
firewall_manager = FirewallManager(db)

# Traffic Sniffer Setup
traffic_buffer = []
traffic_lock = threading.Lock()

# Track discovered IPs to avoid redundant scans
discovered_ips = set()
discovered_lock = threading.Lock()

# Logger Utility
def log_event(message, level='INFO', source='System'):
    log_entry = {
        "level": level,
        "source": source,
        "message": message
    }
    
    try:
        # Prisma create
        run_async(db.log.create(data=log_entry))
        
        # Format for SocketIO (Prisma creates the id/timestamp)
        # We need to fetch the created object or just send a fresh one with uuid
        socketio.emit('new_log', {
            "id": str(uuid.uuid4()),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "level": level,
            "source": source,
            "message": message
        })
    except Exception as e:
        print(f"Error logging to MySQL: {e}")
    
    print(f"[{level}] [{source}] {message}")

def traffic_callback(packet_info):
    global traffic_buffer, discovered_ips
    with traffic_lock:
        traffic_buffer.append(packet_info)
        if len(traffic_buffer) > 100:
            traffic_buffer.pop(0)
    
    # Emit for live dashboard counter
    socketio.emit('traffic_data', packet_info)
    
    # Auto-scan new IPs with Nmap
    src_ip = packet_info.get('src')
    dst_ip = packet_info.get('dst')
    
    for ip in [src_ip, dst_ip]:
        if ip and not ip.startswith('127.') and not ip.startswith('224.'):  # Ignore localhost and multicast
            with discovered_lock:
                if ip not in discovered_ips:
                    discovered_ips.add(ip)
                    # Trigger Nmap scan in background
                    def scan_and_store(target_ip):
                        if network_scanner is None:
                            return  # nmap unavailable; see startup warning
                        log_event(f"New IP detected: {target_ip}. Initiating Nmap scan...", level='INFO', source='AutoScan')
                        device_info = network_scanner.scan_specific_ip(target_ip)
                        
                        if device_info and db.is_connected():
                            device_data = {
                                "name": device_info["name"],
                                "type": device_info["type"],
                                "status": device_info["status"],
                                "ip": device_info["ip"],
                                "mac": device_info["mac"],
                                "vendor": device_info["vendor"],
                                "last_seen": device_info["last_seen"],
                                "risk_score": int(device_info["risk_score"]),
                            }
                            
                            run_async(db.device.upsert(
                                where={"mac": device_info["mac"]},
                                data={
                                    "create": {**device_data, "id": device_info["id"]},
                                    "update": device_data
                                }
                            ))
                            
                            socketio.emit('new_device_discovered', device_info)
                            log_event(f"Device profiled: {device_info['name']} ({device_info['ip']}) - {device_info['vendor']}", 
                                     level='SUCCESS', source='AutoScan')
                    
                    threading.Thread(target=scan_and_store, args=(ip,), daemon=True).start()
    
    # Log significant traffic occasionally
    if time.time() % 5 < 0.1:  # Throttle logging to every ~5 seconds to avoid flooding DB
         log_event(f"Captured packet: {packet_info['src']} -> {packet_info['dst']} ({packet_info['proto']})", level='INFO', source='TrafficSniffer')

sniffer = TrafficSniffer(traffic_callback)

@app.route('/')
def index():
    return "<h1>IoT Defense Backend Running (SocketIO Enabled)</h1>"

@app.route('/api/health', methods=['GET'])
def health_check():
    db_status = "connected" if db is not None else "disconnected"
    return jsonify({"status": "healthy", "database": db_status})

@socketio.on('connect')
def handle_connect():
    # Reject unauthenticated realtime clients (issue #9): the dashboard must
    # hold a valid session cookie before it can observe events.
    if current_identity(app)[0] is None:
        return False
    print('Client connected')
    emit('status', {'msg': 'Connected to Defense Grid Backend'})
    log_event("User connection established", level='INFO', source='Auth')

@socketio.on('start_scan')
def handle_scan_request():
    log_event("Full Spectrum Discovery initiated", level='INFO', source='System')
    emit('scan_status', {'status': 'scanning', 'message': 'Synchronizing parallel engines...'})
    
    def run_parallel_discovery():
        results = {"network": [], "wireless": [], "bluetooth": []}
        
        def scan_network():
            if network_scanner is None:
                log_event("Network scanning unavailable: nmap binary not found", level='ERROR', source='Scanner')
                return
            log_event("Launching Nmap discovery...", level='INFO', source='Scanner')
            results["network"] = network_scanner.scan_subnet()
            log_event(f"Nmap complete ({len(results['network'])} devices)", level='SUCCESS', source='Scanner')

        def scan_wireless():
            log_event("Scanning WiFi signals...", level='INFO', source='Kismet')
            results["wireless"] = wireless_scanner.scan()
            log_event(f"Wireless complete ({len(results['wireless'])} signals)", level='SUCCESS', source='Kismet')

        def scan_bluetooth():
            log_event("Auditing Bluetooth proximity...", level='INFO', source='BlueHydra')
            results["bluetooth"] = bluetooth_scanner.scan()
            log_event(f"Bluetooth complete ({len(results['bluetooth'])} devices)", level='SUCCESS', source='BlueHydra')

        threads = [
            threading.Thread(target=scan_network),
            threading.Thread(target=scan_wireless),
            threading.Thread(target=scan_bluetooth)
        ]

        for t in threads: t.start()
        for t in threads: t.join()

        total_found = results["network"] + results["wireless"] + results["bluetooth"]
        
        if db.is_connected():
            for device in total_found:
                # Prepare data for Prisma upsert
                device_data = {
                    "name": device["name"],
                    "type": device["type"],
                    "status": device["status"],
                    "ip": device["ip"],
                    "mac": device["mac"],
                    "vendor": device["vendor"],
                    "last_seen": device["last_seen"],
                    "risk_score": int(device["risk_score"]),
                }
                
                run_async(db.device.upsert(
                    where={"mac": device["mac"]},
                    data={
                        "create": {**device_data, "id": device["id"]},
                        "update": device_data
                    }
                ))
        
        log_event(f"Full Spectrum Scan complete. Found {len(total_found)} total assets.", level='SUCCESS', source='System')
        socketio.emit('scan_complete', {'devices': total_found})

    threading.Thread(target=run_parallel_discovery).start()

# Logs API
@app.route('/api/logs', methods=['GET'])
def get_logs():
    if db.is_connected():
        logs = run_async(db.log.find_many(order={"timestamp": "desc"}, take=100))
        # Convert objects to dicts for JSON serialization
        results = []
        for log in logs:
            results.append({
                "id": log.id,
                "timestamp": log.timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
                "level": log.level,
                "source": log.source,
                "message": log.message
            })
        return jsonify(results)
    return jsonify([])

@app.route('/api/logs/clear', methods=['POST'])
def clear_logs():
    if db.is_connected():
        run_async(db.log.delete_many())
        log_event("System logs cleared by administrator", level='WARN', source='Audit')
        return jsonify({"status": "Logs cleared"})
    return jsonify({"error": "DB not available"}), 500

from flask import send_file
import io

@app.route('/api/logs/export-pcap', methods=['GET'])
def export_pcap():
    pcap_bytes = sniffer.get_pcap_data()
    if pcap_bytes:
        return send_file(
            io.BytesIO(pcap_bytes),
            mimetype='application/vnd.tcpdump.pcap',
            as_attachment=True,
            download_name=f"traffic_export_{int(time.time())}.pcap"
        )
    return jsonify({"error": "No traffic captured yet"}), 404

# Firewall Rules API
@app.route('/api/firewall', methods=['GET'])
def get_firewall_rules():
    if db.is_connected():
        rules = run_async(db.firewallrule.find_many())
        results = [rule.dict() for rule in rules]
        return jsonify(results)
    return jsonify([])

@app.route('/api/firewall', methods=['POST'])
def save_firewall_rule():
    if db.is_connected():
        rule = request.json
        if not rule.get('id'):
            rule['id'] = str(time.time())
        
        # Prepare data for Prisma
        rule_data = {
            "id": rule["id"],
            "name": rule["name"],
            "action": rule["action"],
            "type": rule["type"],
            "protocol": rule["protocol"],
            "port": str(rule["port"]),
            "status": rule["status"]
        }

        run_async(db.firewallrule.upsert(
            where={"id": rule["id"]},
            data={
                "create": rule_data,
                "update": rule_data
            }
        ))
        
        # Apply to system
        all_rules_objs = run_async(db.firewallrule.find_many())
        all_rules = [r.dict() for r in all_rules_objs]
        firewall_manager.apply_rules(all_rules)
        
        log_event(f"Firewall rule updated & applied: {rule['name']} ({rule['action']})", level='INFO', source='Firewall')
        return jsonify({"status": "Rule saved and applied", "rule": rule})
    return jsonify({"error": "DB not available"}), 500

@app.route('/api/firewall/<rule_id>', methods=['DELETE'])
def delete_firewall_rule(rule_id):
    if db.is_connected():
        run_async(db.firewallrule.delete(where={"id": rule_id}))
        
        # Re-apply remaining rules
        all_rules_objs = run_async(db.firewallrule.find_many())
        all_rules = [r.dict() for r in all_rules_objs]
        firewall_manager.apply_rules(all_rules)
        
        log_event(f"Firewall rule deleted: ID {rule_id}", level='WARN', source='Firewall')
        return jsonify({"status": "Rule deleted and system updated"})
    return jsonify({"error": "DB not available"}), 500

@app.route('/api/devices', methods=['GET'])
def get_devices():
    if db.is_connected():
        devices = run_async(db.device.find_many())
        results = [d.dict() for d in devices]
        return jsonify(results)
    return jsonify([])

@app.route('/api/stats', methods=['GET'])
def get_stats():
    stats = {
        "total_devices": 0,
        "online_devices": 0,
        "vulnerable_devices": 0
    }
    if db.is_connected():
        stats["total_devices"] = run_async(db.device.count())
        stats["online_devices"] = run_async(db.device.count(where={"status": "Online"}))
        stats["vulnerable_devices"] = run_async(db.device.count(where={"risk_score": {"gt": 7}}))
        
        # Add Firewall Stats
        fw_stats = firewall_manager.get_stats()
        stats.update(fw_stats)
    return jsonify(stats)

@app.route('/api/firewall/stats', methods=['GET'])
def get_firewall_stats():
    return jsonify(firewall_manager.get_stats())

import subprocess

class ToolsManager:
    def __init__(self, socketio):
        self.socketio = socketio
        self.tools = {
            'Kismet': {'status': 'STANDBY', 'binary': 'kismet'},
            'BlueHydra': {'status': 'STANDBY', 'binary': 'blueutil'},
            'Nmap': {'status': 'ACTIVE', 'binary': 'nmap'},
            'Wireshark (Sniffer)': {'status': 'RUNNING', 'binary': None}
        }

    def check_installations(self):
        for name, info in self.tools.items():
            if info['binary']:
                try:
                    subprocess.run(['which', info['binary']], capture_output=True, check=True)
                except subprocess.CalledProcessError:
                    if info['status'] != 'ACTIVE':
                        self.tools[name]['status'] = 'MISSING'

    def toggle_tool(self, tool_name, action):
        if tool_name not in self.tools:
            return False
        
        if action == 'start':
            # Fallbacks for Mac tools
            if tool_name == 'Kismet':
                def run_wireless_discovery():
                    log_event("Starting Wireless Discovery via Native Engine", level='INFO', source='Kismet')
                    networks = wireless_scanner.scan()
                    if db.is_connected():
                        for net in networks:
                            device_data = {
                                "name": net["name"],
                                "type": net["type"],
                                "status": net["status"],
                                "ip": net["ip"],
                                "mac": net["mac"],
                                "vendor": net["vendor"],
                                "last_seen": net["last_seen"],
                                "risk_score": int(net["risk_score"]),
                            }
                            run_async(db.device.upsert(
                                where={"mac": net["mac"]},
                                data={
                                    "create": {**device_data, "id": net["id"]},
                                    "update": device_data
                                }
                            ))
                    socketio.emit('scan_complete', {'devices': networks})
                    log_event(f"Wireless Discovery complete. Found {len(networks)} signals.", level='SUCCESS', source='Kismet')
                
                threading.Thread(target=run_wireless_discovery).start()
                self.tools[tool_name]['status'] = 'ACTIVE'
            
            elif tool_name == 'BlueHydra':
                def run_bluetooth_discovery():
                    log_event("Starting Bluetooth Discovery via Native Engine", level='INFO', source='BlueHydra')
                    bt_devices = bluetooth_scanner.scan()
                    if db.is_connected():
                        for dev in bt_devices:
                            device_data = {
                                "name": dev["name"],
                                "type": dev["type"],
                                "status": dev["status"],
                                "ip": dev["ip"],
                                "mac": dev["mac"],
                                "vendor": dev["vendor"],
                                "last_seen": dev["last_seen"],
                                "risk_score": int(dev["risk_score"]),
                            }
                            run_async(db.device.upsert(
                                where={"mac": dev["mac"]},
                                data={
                                    "create": {**device_data, "id": dev["id"]},
                                    "update": device_data
                                }
                            ))
                    socketio.emit('scan_complete', {'devices': bt_devices})
                    log_event(f"Bluetooth Discovery complete. Found {len(bt_devices)} devices.", level='SUCCESS', source='BlueHydra')
                
                threading.Thread(target=run_bluetooth_discovery).start()
                self.tools[tool_name]['status'] = 'ACTIVE'
            
            else:
                binary = self.tools[tool_name]['binary']
                if binary:
                    try:
                        subprocess.run(['which', binary], capture_output=True, check=True)
                        self.tools[tool_name]['status'] = 'ACTIVE'
                        log_event(f"Started {tool_name} monitoring service", level='SUCCESS', source=tool_name)
                    except subprocess.CalledProcessError:
                        self.tools[tool_name]['status'] = 'ERROR (NOT INSTALLED)'
                        log_event(f"Failed to start {tool_name}: Service binary not found", level='ERROR', source=tool_name)
                else:
                    if tool_name == 'Wireshark (Sniffer)':
                        sniffer.start()
                        self.tools[tool_name]['status'] = 'RUNNING'
        
        elif action == 'stop':
            self.tools[tool_name]['status'] = 'STANDBY'
            if tool_name == 'Wireshark (Sniffer)':
                sniffer.stop()
            log_event(f"Suspended {tool_name} service", level='WARN', source=tool_name)

        self.socketio.emit('tools_update', self.tools)
        return True

tools_manager = ToolsManager(socketio)

@socketio.on('toggle_tool')
def handle_tool_toggle(data):
    tool_name = data.get('name')
    action = data.get('action') # 'start' or 'stop'
    tools_manager.toggle_tool(tool_name, action)

@app.route('/api/tools', methods=['GET'])
def get_tools_status():
    tools_manager.check_installations()
    return jsonify(tools_manager.tools)

@app.route('/api/risk-assessment', methods=['GET'])
def get_risk_assessment():
    """
    Real-time comprehensive risk assessment of all discovered devices
    """
    if not db.is_connected():
        return jsonify({"error": "Database not available"}), 503
    
    try:
        # Fetch all devices
        devices = run_async(db.device.find_many())
        
        if not devices:
            return jsonify({
                "total_devices": 0,
                "risk_distribution": {"low": 0, "moderate": 0, "high": 0, "critical": 0},
                "average_risk_score": 0,
                "high_risk_devices": [],
                "top_vulnerabilities": [],
                "risk_timeline": []
            })
        
        # Initialize counters
        risk_distribution = {"low": 0, "moderate": 0, "high": 0, "critical": 0}
        total_risk_score = 0
        high_risk_devices = []
        vulnerability_counts = {}
        
        # Analyze each device
        for device in devices:
            device_dict = device.dict()
            risk_score = device_dict.get('risk_score', 0)
            total_risk_score += risk_score
            
            # Categorize by risk level
            if risk_score >= 8:
                risk_distribution["critical"] += 1
                high_risk_devices.append({
                    "name": device_dict.get('name'),
                    "ip": device_dict.get('ip'),
                    "type": device_dict.get('type'),
                    "risk_score": risk_score,
                    "vulnerabilities": device_dict.get('vulnerabilities', [])
                })
            elif risk_score >= 7:
                risk_distribution["high"] += 1
                high_risk_devices.append({
                    "name": device_dict.get('name'),
                    "ip": device_dict.get('ip'),
                    "type": device_dict.get('type'),
                    "risk_score": risk_score,
                    "vulnerabilities": device_dict.get('vulnerabilities', [])
                })
            elif risk_score >= 4:
                risk_distribution["moderate"] += 1
            else:
                risk_distribution["low"] += 1
            
            # Count vulnerabilities
            vulnerabilities = device_dict.get('vulnerabilities', [])
            if isinstance(vulnerabilities, list):
                for vuln in vulnerabilities:
                    if isinstance(vuln, str):
                        # Extract vulnerability type (first part before colon or dash)
                        vuln_type = vuln.split(':')[0].split('-')[0].strip()
                        vulnerability_counts[vuln_type] = vulnerability_counts.get(vuln_type, 0) + 1
        
        # Sort vulnerabilities by frequency
        top_vulnerabilities = sorted(
            [{"type": k, "count": v} for k, v in vulnerability_counts.items()],
            key=lambda x: x['count'],
            reverse=True
        )[:10]
        
        # Sort high-risk devices by score
        high_risk_devices.sort(key=lambda x: x['risk_score'], reverse=True)
        
        # Calculate average risk
        average_risk = total_risk_score / len(devices) if devices else 0
        
        # Determine overall security posture
        critical_count = risk_distribution["critical"]
        high_count = risk_distribution["high"]
        
        if critical_count > 0 or high_count > 3:
            security_posture = "CRITICAL"
            posture_color = "red"
            recommendation = "Immediate action required. Multiple critical vulnerabilities detected."
        elif high_count > 0 or risk_distribution["moderate"] > 5:
            security_posture = "NEEDS ATTENTION"
            posture_color = "orange"
            recommendation = "Review and remediate high-risk devices within 24-48 hours."
        elif risk_distribution["moderate"] > 0:
            security_posture = "FAIR"
            posture_color = "yellow"
            recommendation = "Monitor moderate-risk devices. Consider security improvements."
        else:
            security_posture = "GOOD"
            posture_color = "green"
            recommendation = "Maintain current security posture. Continue monitoring."
        
        return jsonify({
            "total_devices": len(devices),
            "risk_distribution": risk_distribution,
            "average_risk_score": round(average_risk, 2),
            "security_posture": security_posture,
            "posture_color": posture_color,
            "recommendation": recommendation,
            "high_risk_devices": high_risk_devices[:10],  # Top 10
            "top_vulnerabilities": top_vulnerabilities,
            "stats": {
                "critical_devices": risk_distribution["critical"],
                "high_risk_devices": risk_distribution["high"],
                "moderate_risk_devices": risk_distribution["moderate"],
                "low_risk_devices": risk_distribution["low"],
                "total_vulnerabilities": sum(vulnerability_counts.values()),
                "unique_vulnerability_types": len(vulnerability_counts)
            }
        })
        
    except Exception as e:
        print(f"Risk assessment error: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500

# NOTE: the entrypoint block stays at the bottom of this file so that every
# route above is registered before the blocking server call runs. Previously
# it sat mid-file and routes defined after it (e.g. /api/risk-assessment)
# were never registered when running `python app.py`.
if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5001))
    print(f"SocketIO Server starting on port {port}")

    try:
        # Connect to database using the persistent event loop
        run_async(connect_db())

        # Verify connection
        if not db.is_connected():
            print("CRITICAL: Failed to connect to database at startup.")
    except Exception as e:
        print(f"CRITICAL: Database initialization error: {e}")
        import traceback
        traceback.print_exc()

    tools_manager.check_installations()
    with app.app_context():
        log_event("Defense Grid Kernel Initialized (MySQL Backend Active)", level='SUCCESS', source='Kernel')

    # Debug mode is opt-in via FLASK_DEBUG=1 and forced off in production.
    debug_mode = os.getenv("FLASK_DEBUG", "0") in ("1", "true", "True") and FLASK_ENV != "production"
    try:
        socketio.run(app, debug=debug_mode, port=port, host='0.0.0.0')
    finally:
        # Cleanup
        try:
            run_async(disconnect_db())
        except:
            pass
