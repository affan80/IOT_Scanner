# Defense Grid - IoT Asset Manager

A defensive IoT asset inventory application built with Flask, MongoDB, and Next.js.
This tool is designed for educational purposes to demonstrate asset tracking and visualization.

## Prerequisites
- Node.js & npm
- Python 3.8+
- MongoDB (running locally or a cloud URI)

## Setup

### 1. Database
Ensure MongoDB is running locally on port 27017.
If using a custom URI, create a `.env` file in `server/`:
```env
MONGO_URI=mongodb://localhost:27017/iot_asset_manager
```

### 2. Backend (Flask)
Navigate to the `server` directory:
```bash
cd server
pip install -r requirements.txt
python app.py
```
The server will start on `http://localhost:5000`.

### 3. Frontend (Next.js)
Open a new terminal and navigate to the `client` directory:
```bash
cd client
npm install
npm run dev
```
The dashboard will be available at `http://localhost:3000`.

## Features
- **Network Scan Simulation**: Generates legitimate-looking IoT device data.
- **Asset Inventory**: Lists devices with IP, MAC, and Vendor information.
- **Risk Assessment**: Mock vulnerability scoring.
- **Premium UI**: Dark mode with glassmorphism and neon accents.
