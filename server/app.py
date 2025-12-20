from flask import Flask, jsonify, request
from flask_cors import CORS
from database import db
from scanner import scan_network_simulation
import os

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

@app.route('/')
def index():
    return "<h1>Backend is Running</h1><p>Please visit the Frontend at <a href='http://localhost:3000'>http://localhost:3000</a></p>"

@app.route('/api/health', methods=['GET'])
def health_check():
    db_status = "connected" if db is not None else "disconnected"
    return jsonify({"status": "healthy", "database": db_status})

@app.route('/api/scan', methods=['POST'])
def scan_network():
    print("Initiating Scan...")
    new_devices = scan_network_simulation()
    
    if db is not None:
        devices_collection = db.devices
        for device in new_devices:
            # Update existing device by MAC or insert new
            devices_collection.update_one(
                {"mac": device["mac"]},
                {"$set": device},
                upsert=True
            )
            
    print(f"Scan complete. Found {len(new_devices)} devices.")
    return jsonify({
        "message": "Scan complete", 
        "devices_found": len(new_devices), 
        "data": new_devices
    })

@app.route('/api/devices', methods=['GET'])
def get_devices():
    devices = []
    if db is not None:
        # Exclude _id from result
        devices = list(db.devices.find({}, {"_id": 0}))
    return jsonify(devices)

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
        # Count vulnerable via status OR high risk score
        stats["vulnerable_devices"] = db.devices.count_documents({
            "$or": [
                {"status": "Vulnerable"},
                {"risk_score": {"$gt": 7}}
            ]
        })
        
    return jsonify(stats)

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    print(f"Server starting on port {port}")
    app.run(debug=True, port=port)
