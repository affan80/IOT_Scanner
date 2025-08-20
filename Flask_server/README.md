# IoT Scanner API

A Flask-based REST API for network scanning using nmap.

## Deployment to Heroku

### Prerequisites
- Heroku CLI installed
- Git repository initialized

### Steps to Deploy

1. **Navigate to Flask_server directory:**
   ```bash
   cd Flask_server
   ```

2. **Initialize git repository (if not already done):**
   ```bash
   git init
   git add .
   git commit -m "Initial commit"
   ```

3. **Create Heroku app:**
   ```bash
   heroku create your-app-name
   ```

4. **Deploy to Heroku:**
   ```bash
   git push heroku main
   ```

5. **Verify deployment:**
   ```bash
   heroku open
   ```

### API Endpoints

- `GET /` - Welcome message and API documentation
- `GET /health` - Health check endpoint
- `POST /scan` - Scan a target IP/hostname

### Example Usage

```bash
# Health check
curl https://your-app-name.herokuapp.com/health

# Scan a target
curl -X POST https://your-app-name.herokuapp.com/scan \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org"}'
