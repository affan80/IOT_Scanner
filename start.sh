#!/bin/bash

# IoT Scanner Application Startup Script

# Exit on any error
set -e

echo "🚀 Starting IoT Scanner Application..."

# Check if we're in the right directory
if [ ! -d "Flask_server" ] || [ ! -d "client" ] || [ ! -d "server" ]; then
    echo "❌ Error: Required directories (Flask_server, client, server) not found!"
    echo "Please run this script from the project root directory."
    exit 1
fi

echo "✅ Project structure verified"

# Function to check if a command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Check for required tools
echo "🔍 Checking for required tools..."
if ! command_exists python3; then
    echo "❌ Python 3 is required but not found"
    exit 1
fi

if ! command_exists node; then
    echo "❌ Node.js is required but not found"
    exit 1
fi

if ! command_exists npm; then
    echo "❌ npm is required but not found"
    exit 1
fi

echo "✅ All required tools found"

# Set up Python virtual environment for Flask server
echo "🐍 Setting up Python environment..."
cd Flask_server
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

echo "Activating virtual environment..."
source venv/bin/activate

echo "Installing Python dependencies..."
pip install -r requirements.txt

cd ..

# Set up Node.js environment for client
echo "📦 Setting up client environment..."
cd client
echo "Installing Node.js dependencies..."
npm install

cd ..

# Set up Node.js environment for server
echo "🖥️ Setting up server environment..."
cd server
echo "Installing server dependencies..."
npm install

cd ..

# Create a simple startup script for Railpack
echo "📝 Creating startup scripts..."

# Create a script to run the Flask backend
cat > run_backend.sh << 'EOF'
#!/bin/bash
cd Flask_server
source venv/bin/activate
export FLASK_APP=app.py
export FLASK_ENV=production
python app.py
EOF

chmod +x run_backend.sh

# Create a script to run the client frontend
cat > run_client.sh << 'EOF'
#!/bin/bash
cd client
npm run dev
EOF

chmod +x run_client.sh

# Create a script to run the server
cat > run_server.sh << 'EOF'
#!/bin/bash
cd server
npm run dev
EOF

chmod +x run_server.sh

echo "✅ Startup scripts created"

echo "🎉 IoT Scanner setup complete!"
echo ""
echo "To run the application components separately:"
echo "  - Backend (Flask):  ./run_backend.sh"
echo "  - Client (Next.js): ./run_client.sh"
echo "  - Server:           ./run_server.sh"
echo ""
echo "For Railpack deployment, you may need to specify which component to deploy."

# For Railpack, let's create a simple web process
echo "web: ./run_client.sh" > Procfile