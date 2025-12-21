# Railpack Deployment Guide for IoT Scanner

## Overview
This guide explains how to deploy the IoT Scanner application using Railpack.

## Deployment Process

### 1. Build Process
Railpack will automatically run:
```bash
cd client && NEXT_TELEMETRY_DISABLED=1 npx next build
```

### 2. Deployment Process
Railpack will automatically run:
```bash
cd client && NEXT_TELEMETRY_DISABLED=1 PORT=$PORT npx next start
```

## Troubleshooting

### Common Issues

1. **Prerendering Errors**: 
   - We've added global error handling files to prevent build failures
   - Files created: `global-error.tsx`, `error.tsx`, and `not-found.tsx`

2. **Workspace Root Warnings**:
   - These are harmless warnings that don't affect functionality
   - They occur due to multiple package-lock.json files in the project

3. **Port Already in Use**:
   - During local testing, if you see "address already in use" errors, it means the application is already running
   - This is normal behavior and not an error condition

### Build Success Verification
A successful build will show output similar to:
```
▲ Next.js 16.1.0 (Turbopack)
  Collecting page data using 7 workers in 221.3ms 
  ✓ Collecting page data using 7 workers in 221.3ms 
  ✓ Generating static pages using 7 workers (6/6) in 212.0ms
  ✓ Finalizing page optimization in 7.5ms    

Route (app)
┌ ○ /
├ ○ /_not-found
├ ○ /firewall
└ ○ /logs
```

## File Structure
The deployment relies on these key files:
- `.railpack` - Railpack configuration
- `Procfile` - Process definitions
- `package.json` - Build scripts
- `client/next.config.ts` - Next.js configuration

## Environment Variables
The application uses the following environment variables:
- `PORT` - Server port (provided by Railpack)

For more information about Railpack deployment, visit: https://railpack.com