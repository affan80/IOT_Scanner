import eventlet
eventlet.monkey_patch()
import os
import threading
import time
from pymongo import MongoClient
from dotenv import load_dotenv
from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from scanner import NetworkScanner, TrafficSniffer, WirelessScanner, BluetoothScanner

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/iot_asset_manager")

def get_db():
    try:
        client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2000)
        return client.iot_asset_manager
    except Exception as e:
        print(f"Error connecting to MongoDB: {e}")
        return None

db = get_db()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv("SECRET_KEY", "secret!")
CORS(app, resources={r"/*": {"origins": "*"}}, supports_credentials=True, methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')

# Initialize Scanners
network_scanner = NetworkScanner()
wireless_scanner = WirelessScanner()
bluetooth_scanner = BluetoothScanner()

# Traffic Sniffer Setup
traffic_buffer = []
traffic_lock = threading.Lock()

import uuid

# Logger Utility
def log_event(message, level='INFO', source='System'):
    log_entry = {
        "id": str(uuid.uuid4()),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "level": level,
        "source": source,
        "message": message
    }
    if db is not None:
        db.logs.insert_one(log_entry.copy())
    
    # Remove _id for JSON serializability
    if '_id' in log_entry:
        del log_entry['_id']
    
    socketio.emit('new_log', log_entry)
    print(f"[{level}] [{source}] {message}")

def traffic_callback(packet_info):
    global traffic_buffer
    with traffic_lock:
        traffic_buffer.append(packet_info)
        if len(traffic_buffer) > 100:
            traffic_buffer.pop(0)
    
    # Emit for live dashboard counter
    socketio.emit('traffic_data', packet_info)
    
    # Log significant traffic occasionally or if it matches a "threat" pattern
    # For "realtime" feel, let's log any packet to the log stream if it's new
    if time.time() % 5 < 0.1: # Throttle logging to every ~5 seconds to avoid flooding DB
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
    print('Client connected')
    emit('status', {'msg': 'Connected to Defense Grid Backend'})
    log_event("User connection established", level='INFO', source='Auth')

@socketio.on('start_scan')
def handle_scan_request():
    log_event("Network scan requested by user", level='INFO', source='Scanner')
    emit('scan_status', {'status': 'scanning', 'message': 'Initiating Nmap discovery...'})
    
    def run_scan():
        try:
            devices = network_scanner.scan_subnet()
            log_event(f"Nmap scan complete. Found {len(devices)} devices.", level='SUCCESS', source='Scanner')
            
            if db is not None:
                devices_collection = db.devices
                for device in devices:
                    devices_collection.update_one(
                        {"mac": device["mac"]},
                        {"$set": device},
                        upsert=True
                    )
            
            socketio.emit('scan_complete', {'devices': devices})
        except Exception as e:
            log_event(f"Scanner error: {str(e)}", level='ERROR', source='Scanner')

    threading.Thread(target=run_scan).start()

# Logs API
@app.route('/api/logs', methods=['GET'])
def get_logs():
    if db is not None:
        logs = list(db.logs.find({}, {"_id": 0}).sort("timestamp", -1).limit(100))
        return jsonify(logs)
    return jsonify([])

@app.route('/api/logs/clear', methods=['POST'])
def clear_logs():
    if db is not None:
        db.logs.delete_many({})
        log_event("System logs cleared by administrator", level='WARN', source='Audit')
        return jsonify({"status": "Logs cleared"})
    return jsonify({"error": "DB not available"}), 500

# Firewall Rules API
@app.route('/api/firewall', methods=['GET'])
def get_firewall_rules():
    if db is not None:
        rules = list(db.firewall.find({}, {"_id": 0}))
        return jsonify(rules)
    return jsonify([])

@app.route('/api/firewall', methods=['POST'])
def save_firewall_rule():
    if db is not None:
        rule = request.json
        if not rule.get('id'):
            rule['id'] = str(time.time())
        
        db.firewall.update_one(
            {"id": rule["id"]},
            {"$set": rule},
            upsert=True
        )
        log_event(f"Firewall rule updated: {rule['name']} ({rule['action']})", level='INFO', source='Firewall')
        return jsonify({"status": "Rule saved", "rule": rule})
    return jsonify({"error": "DB not available"}), 500

@app.route('/api/firewall/<rule_id>', methods=['DELETE'])
def delete_firewall_rule(rule_id):
    if db is not None:
        db.firewall.delete_one({"id": rule_id})
        log_event(f"Firewall rule deleted: ID {rule_id}", level='WARN', source='Firewall')
        return jsonify({"status": "Rule deleted"})
    return jsonify({"error": "DB not available"}), 500

@app.route('/api/devices', methods=['GET'])
def get_devices():
    if db is not None:
        devices = list(db.devices.find({}, {"_id": 0}))
        return jsonify(devices)
    return jsonify([])

@app.route('/api/stats', methods=['GET'])
def get_stats():
    stats = {
        "total_devices": 0,
        "online_devices": 0,
        "vulnerable_devices": 0
    }
    if db is not None:
        stats["total_devices"] = db.devices.count_documents({})
        stats["online_devices"] = db.devices.count_documents({"status": "Online"})
        stats["vulnerable_devices"] = db.devices.count_documents({"risk_score": {"$gt": 7}})
    return jsonify(stats)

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
                    if db is not None:
                        for net in networks:
                            db.devices.update_one({"mac": net["mac"]}, {"$set": net}, upsert=True)
                    socketio.emit('scan_complete', {'devices': networks})
                    log_event(f"Wireless Discovery complete. Found {len(networks)} signals.", level='SUCCESS', source='Kismet')
                
                threading.Thread(target=run_wireless_discovery).start()
                self.tools[tool_name]['status'] = 'ACTIVE'
            
            elif tool_name == 'BlueHydra':
                def run_bluetooth_discovery():
                    log_event("Starting Bluetooth Discovery via Native Engine", level='INFO', source='BlueHydra')
                    bt_devices = bluetooth_scanner.scan()
                    if db is not None:
                        for dev in bt_devices:
                            db.devices.update_one({"mac": dev["mac"]}, {"$set": dev}, upsert=True)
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

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5001))
    print(f"SocketIO Server starting on port {port}")
    tools_manager.check_installations()
    with app.app_context():
        log_event("Defense Grid Kernel Initialized", level='SUCCESS', source='Kernel')
    socketio.run(app, debug=True, port=port, host='0.0.0.0')
