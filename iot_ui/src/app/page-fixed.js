"use client"
import React, { useState, useEffect } from 'react'

export default function IoTScanner() {
  const [scanResults, setScanResults] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [targetRange, setTargetRange] = useState('192.168.1.0/24')
  const [singleIP, setSingleIP] = useState('')
  const [scanType, setScanType] = useState('network')

  const API_BASE_URL = 'http://localhost:5001'

  const scanNetwork = async () => {
    setLoading(true)
    setError(null)
    try {
      const response = await fetch(`${API_BASE_URL}/scan/network`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ target: targetRange })
      })
      
      if (!response.ok) {
        throw new Error('Scan failed')
      }
      
      const data = await response.json()
      setScanResults(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const scanSingleDevice = async () => {
    setLoading(true)
    setError(null)
    try {
      const response = await fetch(`${API_BASE_URL}/scan/device`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ target: singleIP })
      })
      
      if (!response.ok) {
        throw new Error('Scan failed')
      }
      
      const data = await response.json()
      setScanResults(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const getRiskColor = (probability) => {
    if (probability >= 80) return 'text-red-600'
    if (probability >= 50) return 'text-yellow-600'
    return 'text-green-600'
  }

  const getSeverityColor = (severity) => {
    switch(severity) {
      case 'high': return 'bg-red-100 text-red-800'
      case 'medium': return 'bg-yellow-100 text-yellow-800'
      case 'low': return 'bg-green-100 text-green-800'
      default: return 'bg-gray-100 text-gray-800'
    }
  }

  return (
    <div className="min-h-screen bg-gray-50 py-8">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="text-center mb-8">
          <h1 className="text-4xl font-bold text-gray-900 mb-2">IoT Device Scanner</h1>
          <p className="text-lg text-gray-600">Discover and analyze IoT devices on your network</p>
        </div>

        <div className="bg-white rounded-lg shadow-lg p-6 mb-8">
          <h2 className="text-2xl font-semibold mb-4">Scan Configuration</h2>
          
          <div className="mb-4">
            <label className="block text-sm font-medium text-gray-700 mb-2">Scan Type</label>
            <div className="flex space-x-4">
              <label className="flex items-center">
                <input
                  type="radio"
                  value="network"
                  checked={scanType === 'network'}
                  onChange={(e) => setScanType(e.target.value)}
                  className="mr-2"
                />
                Network Range
              </label>
              <label className="flex items-center">
                <input
                  type="radio"
                  value="single"
                  checked={scanType === 'single'}
                  onChange={(e) => setScanType(e.target.value)}
                  className="mr-2"
                />
                Single Device
              </label>
            </div>
          </div>

          {scanType === 'network' ? (
            <div className="mb-4">
              <label className="block text-sm font-medium text-gray-700 mb-2">Network Range</label>
              <input
                type="text"
                value={targetRange}
                onChange={(e) => setTargetRange(e.target.value)}
                className="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                placeholder="e.g., 192.168.1.0/24"
              />
            </div>
          ) : (
            <div className="mb-4">
              <label className="block text-sm font-medium text-gray-700 mb-2">IP Address</label>
              <input
                type="text"
                value={singleIP}
                onChange={(e) => setSingleIP(e.target.value)}
                className="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                placeholder="e.g., 192.168.1.100"
              />
            </div>
          )}

          <button
            onClick={scanType === 'network' ? scanNetwork : scanSingleDevice}
            disabled={loading}
            className="w-full bg-blue-600 text-white py-2 px-4 rounded-md hover:bg-blue-700 disabled:opacity-50"
          >
            {loading ? 'Scanning...' : 'Start Scan'}
          </button>
        </div>

        {error && (
          <div className="bg-red-100 border border-red-400 text-red-700 px-4 py-3 rounded mb-4">
            <strong>Error:</strong> {error}
          </div>
        )}

        {scanResults && (
          <div className="bg-white rounded-lg shadow-lg p-6">
            <h2 className="text-2xl font-semibold mb-4">Scan Results</h2>
            
            {scanResults.devices && (
              <div>
                <p className="text-gray-600 mb-4">
                  Found {scanResults.devices_found} device(s) on {scanResults.target_range || scanResults.scan_time}
                </p>
                
                <div className="space-y-4">
                  {scanResults.devices.map((device, index) => (
                    <div key={index} className="border rounded-lg p-4">
                      <div className="flex justify-between items-start mb-2">
                        <div>
                          <h3 className="text-lg font-semibold">{device.ip}</h3>
                          <p className="text-sm text-gray-600">{device.hostname}</p>
                        </div>
                        <div className="text-right">
                          <span className={`font-semibold ${getRiskColor(device.iot_probability)}`}>
                            {device.iot_probability}% IoT Probability
                          </span>
                          <p className="text-sm text-gray-600">{device.device_type}</p>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4">
                        <div>
                          <h4 className="font-semibold mb-2">Open Ports</h4>
                          <div className="flex flex-wrap gap-1">
                            {device.open_ports.map((port, i) => (
                              <span key={i} className="px-2 py-1 bg-gray-100 text-xs rounded">
                                {port.port} ({port.service})
                              </span>
                            ))}
                          </div>
                        </div>

                        <div>
                          <h4 className="font-semibold mb-2">OS Information</h4>
                          <p className="text-sm text-gray-600">
                            {device.os_info?.name || 'Unknown'}
                          </p>
                        </div>
                      </div>

                      {device.vulnerabilities.length > 0 && (
                        <div className="mt-4">
                          <h4 className="font-semibold mb-2">Vulnerabilities</h4>
                          <div className="space-y-2">
                            {device.vulnerabilities.map((vuln, i) => (
                              <div key={i} className={`p-2 rounded text-sm ${getSeverityColor(vuln.severity)}`}>
                                <strong>{vuln.type}:</strong> {vuln.description}
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
