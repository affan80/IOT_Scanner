# Procfile for IoT Scanner Application
# This tells Railpack how to run the application

# For a full deployment, you might want to run multiple processes:
# web: ./run_client.sh
# api: ./run_backend.sh
# worker: ./run_server.sh

# For simplicity, we'll start with the client frontend:
web: cd client && NEXT_TELEMETRY_DISABLED=1 PORT=$PORT npx next start