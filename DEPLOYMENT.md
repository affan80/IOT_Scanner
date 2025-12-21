# IoT Scanner Deployment Guide

## Overview
This document explains how to deploy the IoT Scanner application using Railpack or other deployment platforms.

## Project Structure
```
.
├── Flask_server/     # Python Flask backend API
├── client/           # Next.js frontend client
├── server/           # Additional server components
├── start.sh          # Main startup script
├── Procfile          # Railpack deployment instructions
├── runtime.txt       # Python runtime specification
└── package.json      # Root package configuration
```

## Deployment with Railpack

### Prerequisites
- Python 3.7+
- Node.js 14+
- npm 6+

### Automatic Deployment
Railpack should now be able to automatically detect and deploy the application using the provided configuration files.

### Manual Deployment Steps
1. Make the startup script executable:
   ```bash
   chmod +x start.sh
   ```

2. Run the startup script:
   ```bash
   ./start.sh
   ```

3. For individual component deployment:
   - Frontend: `cd client && npm start`
   - Backend: `cd Flask_server && source venv/bin/activate && python app.py`
   - Server: `cd server && npm start`

## Environment Variables
The application may require the following environment variables:
- `PORT` - Port for the web server (default: 3000)
- `FLASK_ENV` - Flask environment (development/production)
- `MONGODB_URI` - MongoDB connection string (if using database)

## Troubleshooting
If you encounter issues during deployment:

1. Ensure all required tools are installed (Python, Node.js, npm)
2. Check that the virtual environment is properly set up
3. Verify network connectivity for downloading dependencies
4. Confirm file permissions are correctly set

For more detailed deployment instructions, refer to `REALTIME_DEPLOYMENT_GUIDE.md`.