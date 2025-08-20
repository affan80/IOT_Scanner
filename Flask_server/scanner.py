import nmap
from flask import Flask, jsonify, request

app = Flask(__name__)

@app.route("/")
def home():
    return "Hello, Flask!"

@app.route("/scan", methods=["POST"])
def scan():
    data = request.json
    target = data.get("target")
    
    if not target:
        return jsonify({"error": "Target is required"}), 400
    
    nm = nmap.PortScanner()
    try:
        nm.scan(target)
        return jsonify(nm[target]), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(debug=True)
