"use client"
import React, { useState, useEffect } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Wifi, Search, Shield, Zap, Server, Smartphone, Laptop, Globe, AlertTriangle, CheckCircle, Clock, Link2, ExternalLink } from 'lucide-react'
import dynamic from 'next/dynamic'
import Image from 'next/image'
import ThemeToggle from '@/components/ui/ThemeToggle'
import AnimatedCard from '@/components/ui/AnimatedCard'
import GradientButton from '@/components/ui/GradientButton'
import LoadingSpinner from '@/components/ui/LoadingSpinner'
import { getDeviceImage, getDeviceFriendlyName } from '@/utils/deviceImages'

// Dynamically import components that might cause hydration issues
const BurgerMenu = dynamic(() => import('@/components/ui/BurgerMenu'), {
  ssr: false,
  loading: () => null
})

export default function ModernIoTScannerFixed() {
  const [isMounted, setIsMounted] = useState(false)
  const [scanResults, setScanResults] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [targetRange, setTargetRange] = useState('192.168.1.0/24')
  const [singleIP, setSingleIP] = useState('')
  const [scanType, setScanType] = useState('network')
  const [scanProgress, setScanProgress] = useState(0)

  const API_BASE_URL = 'http://localhost:5001'

  // Ensure client-side only rendering for state-dependent components
  useEffect(() => {
    setIsMounted(true)
  }, [])

  const scanNetwork = async () => {
    setLoading(true)
    setError(null)
    setScanProgress(0)
    
    // Validate network range format
    const networkRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\/\d{1,2}$/;
    if (!networkRegex.test(targetRange)) {
      setError('Invalid network range format. Please use format like "192.168.1.0/24"');
      setLoading(false);
      return;
    }

    // Simulate progress
    const progressInterval = setInterval(() => {
      setScanProgress(prev => Math.min(prev + 10, 90))
    }, 500)

    try {
      const response = await fetch(`${API_BASE_URL}/scan/network`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ target: targetRange })
      })
      
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        if (response.status === 404) {
          throw new Error(`No devices found in network range: ${targetRange}. Please check if the network range is correct and devices are online.`);
        } else if (response.status === 400) {
          throw new Error(errorData.message || 'Invalid network range format. Please use format like "192.168.1.0/24"');
        } else {
          throw new Error(errorData.message || `Scan failed with status: ${response.status}`);
        }
      }
      
      const data = await response.json()
      
      // Check if any devices were found
      if (!data || !data.devices || data.devices.length === 0) {
        throw new Error(`No devices found in network range: ${targetRange}. The network might be empty or devices might be offline.`);
      }
      
      setScanResults(data)
      setScanProgress(100)
    } catch (err) {
      setError(err.message)
    } finally {
      clearInterval(progressInterval)
      setLoading(false)
      setTimeout(() => setScanProgress(0), 1000)
    }
  }

  const scanSingleDevice = async () => {
    setLoading(true)
    setError(null)
    setScanProgress(0)
    
    // Validate IP address format
    const ipRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    if (!ipRegex.test(singleIP)) {
      setError('Invalid IP address format. Please enter a valid IP address (e.g., 192.168.1.100)');
      setLoading(false);
      return;
    }

    const progressInterval = setInterval(() => {
      setScanProgress(prev => Math.min(prev + 20, 90))
    }, 300)

    try {
      const response = await fetch(`${API_BASE_URL}/scan/device`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ target: singleIP })
      })
      
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        if (response.status === 404) {
          throw new Error(`Device not found at IP: ${singleIP}. Please check if the IP address is correct and the device is online.`);
        } else if (response.status === 400) {
          throw new Error(errorData.message || 'Invalid request. Please check the IP address format.');
        } else {
          throw new Error(errorData.message || `Scan failed with status: ${response.status}`);
        }
      }
      
      const data = await response.json()
      
      // Check if device was actually found
      if (!data || !data.devices || data.devices.length === 0) {
        throw new Error(`No device found at IP: ${singleIP}. The device might be offline or not responding to scan requests.`);
      }
      
      setScanResults(data)
      setScanProgress(100)
    } catch (err) {
      setError(err.message)
    } finally {
      clearInterval(progressInterval)
      setLoading(false)
      setTimeout(() => setScanProgress(0), 1000)
    }
  }

  const scanUrl = async () => {
    setLoading(true)
    setError(null)
    setScanProgress(0)

    // Validate URL format
    const urlRegex = /^https?:\/\/[^\s/$.?#].[^\s]*$/i;
    if (!urlRegex.test(urlToScan)) {
      setError('Invalid URL format. Please enter a valid URL (e.g., https://example.com)');
      setLoading(false);
      return;
    }

    const progressInterval = setInterval(() => {
      setScanProgress(prev => Math.min(prev + 15, 85))
    }, 400)

    try {
      const response = await fetch(`${API_BASE_URL}/scan/url`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ url: urlToScan })
      })
      
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(errorData.error || `URL scan failed with status: ${response.status}`);
      }
      
      const data = await response.json()
      
      // Format URL scan results for display
      const urlResults = {
        url_scan: true,
        security_score: data.security_score,
        risk_level: data.risk_level,
        url_data: data
      }
      
      setScanResults(urlResults)
      setScanProgress(100)
    } catch (err) {
      setError(err.message)
    } finally {
      clearInterval(progressInterval)
      setLoading(false)
      setTimeout(() => setScanProgress(0), 1000)
    }
  }

  const getRiskIcon = (probability) => {
    if (probability >= 80) return <AlertTriangle className="w-5 h-5 text-red-500" />
    if (probability >= 50) return <Shield className="w-5 h-5 text-yellow-500" />
    return <CheckCircle className="w-5 h-5 text-green-500" />
  }

  const getDeviceIcon = (deviceType) => {
    switch(deviceType?.toLowerCase()) {
      case 'router': return <Globe className="w-6 h-6" />
      case 'phone': return <Smartphone className="w-6 h-6" />
      case 'laptop': return <Laptop className="w-6 h-6" />
      case 'server': return <Server className="w-6 h-6" />
      default: return <Wifi className="w-6 h-6" />
    }
  }

  const getSeverityColor = (severity) => {
    switch(severity) {
      case 'high': return 'from-red-500 to-orange-500'
      case 'medium': return 'from-yellow-500 to-amber-500'
      case 'low': return 'from-green-500 to-emerald-500'
      default: return 'from-gray-500 to-slate-500'
    }
  }

  // Prevent server-side rendering of client-dependent components
  if (!isMounted) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 text-white">
        <div className="relative z-10 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <div className="text-center py-20">
            <div className="animate-spin rounded-full h-16 w-16 border-b-2 border-white mx-auto mb-4"></div>
            <p className="text-gray-300">Loading scanner...</p>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 text-white">
      <ThemeToggle />
      {isMounted && <BurgerMenu />}
      
      {/* Animated Background */}
      <div className="fixed inset-0 overflow-hidden pointer-events-none">
        <div className="absolute top-0 -left-4 w-72 h-72 bg-purple-300 rounded-full mix-blend-multiply filter blur-xl opacity-70 animate-blob" />
        <div className="absolute top-0 -right-4 w-72 h-72 bg-yellow-300 rounded-full mix-blend-multiply filter blur-xl opacity-70 animate-blob animation-delay-2000" />
        <div className="absolute -bottom-8 left-20 w-72 h-72 bg-pink-300 rounded-full mix-blend-multiply filter blur-xl opacity-70 animate-blob animation-delay-4000" />
      </div>

      <div className="relative z-10 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <motion.div
          initial={{ opacity: 0, y: -50 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8 }}
          className="text-center mb-12"
        >
          <h1 className="text-6xl font-bold mb-4 bg-gradient-to-r from-blue-400 via-purple-500 to-pink-500 bg-clip-text text-transparent">
            IoT Device Scanner
          </h1>
          <p className="text-xl text-gray-300 max-w-2xl mx-auto">
            Discover and analyze IoT devices on your network with advanced security insights
          </p>
        </motion.div>

        {/* Scan Configuration */}
        <AnimatedCard delay={0.2} className="mb-8">
          <div className="p-8">
            <h2 className="text-3xl font-bold mb-6 flex items-center">
              <Search className="w-8 h-8 mr-3 text-blue-400" />
              Scan Configuration
            </h2>
            
            <div className="grid md:grid-cols-2 gap-6 mb-6">
              <div>
                <label className="block text-sm font-medium mb-3">Scan Type</label>
                <div className="flex flex-wrap gap-4">
                  <label className="flex items-center cursor-pointer">
                    <input
                      type="radio"
                      value="network"
                      checked={scanType === 'network'}
                      onChange={(e) => setScanType(e.target.value)}
                      className="mr-2 text-blue-500"
                    />
                    <span className="text-gray-300">Network Range</span>
                  </label>
                  <label className="flex items-center cursor-pointer">
                    <input
                      type="radio"
                      value="single"
                      checked={scanType === 'single'}
                      onChange={(e) => setScanType(e.target.value)}
                      className="mr-2 text-blue-500"
                    />
                    <span className="text-gray-300">Single Device</span>
                  </label>
                  <label className="flex items-center cursor-pointer">
                    <input
                      type="radio"
                      value="url"
                      checked={scanType === 'url'}
                      onChange={(e) => setScanType(e.target.value)}
                      className="mr-2 text-blue-500"
                    />
                    <span className="text-gray-300">URL/Link</span>
                  </label>
                </div>
              </div>
            </div>

            {scanType === 'network' ? (
              <div className="mb-6">
                <label className="block text-sm font-medium mb-3">Network Range</label>
                <input
                  type="text"
                  value={targetRange}
                  onChange={(e) => setTargetRange(e.target.value)}
                  className="w-full px-4 py-3 bg-white/10 border border-white/20 rounded-xl focus:outline-none focus:border-blue-400 transition-colors"
                  placeholder="e.g., 192.168.1.0/24"
                  suppressHydrationWarning={true}
                />
              </div>
            ) : scanType === 'single' ? (
              <div className="mb-6">
                <label className="block text-sm font-medium mb-3">IP Address</label>
                <input
                  type="text"
                  value={singleIP}
                  onChange={(e) => setSingleIP(e.target.value)}
                  className="w-full px-4 py-3 bg-white/10 border border-white/20 rounded-xl focus:outline-none focus:border-blue-400 transition-colors"
                  placeholder="e.g., 192.168.1.100"
                  suppressHydrationWarning={true}
                />
              </div>
            ) : (
              <div className="mb-6">
                <label className="block text-sm font-medium mb-3">URL/Link</label>
                <input
                  type="text"
                  value={urlToScan}
                  onChange={(e) => setUrlToScan(e.target.value)}
                  className="w-full px-4 py-3 bg-white/10 border border-white/20 rounded-xl focus:outline-none focus:border-blue-400 transition-colors"
                  placeholder="e.g., https://example.com"
                  suppressHydrationWarning={true}
                />
              </div>
            )}

            <div className="flex items-center justify-between">
              <GradientButton
                onClick={
                  scanType === 'network' ? scanNetwork : 
                  scanType === 'single' ? scanSingleDevice : 
                  scanUrl
                }
                disabled={loading}
                variant="primary"
              >
                {loading ? 'Scanning...' : 'Start Scan'}
              </GradientButton>
              
              {loading && (
                <div className="flex items-center space-x-2">
                  <LoadingSpinner size="small" />
                  <span className="text-sm text-gray-300">{scanProgress}%</span>
                </div>
              )}
            </div>
          </div>
        </AnimatedCard>

        {/* Error Display */}
        <AnimatePresence>
          {error && (
            <motion.div
              initial={{ opacity: 0, y: -20 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -20 }}
              className="mb-8"
            >
              <AnimatedCard className="border-red-500/50">
                <div className="p-6 flex items-center space-x-3">
                  <AlertTriangle className="w-6 h-6 text-red-400" />
                  <span className="text-red-300">{error}</span>
                </div>
              </AnimatedCard>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Scan Results */}
        <AnimatePresence>
          {scanResults && (
            <motion.div
              initial={{ opacity: 0, y: 50 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.5 }}
            >
              <AnimatedCard delay={0.4}>
                <div className="p-8">
                  <h2 className="text-3xl font-bold mb-6 flex items-center">
                    <Zap className="w-8 h-8 mr-3 text-yellow-400" />
                    Scan Results
                  </h2>
                  
                  {scanResults.url_scan ? (
                    <div>
                      <div className="mb-6">
                        <h3 className="text-2xl font-bold mb-2">URL Security Analysis</h3>
                        <p className="text-gray-300">
                          Analyzed: <span className="text-blue-400">{scanResults.url_data.url}</span>
                        </p>
                      </div>

                      <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-xl p-6">
                        <div className="flex items-start justify-between mb-4">
                          <div>
                            <h3 className="text-xl font-bold flex items-center">
                              <Link2 className="w-6 h-6 mr-2 text-blue-400" />
                              Security Score
                            </h3>
                            <p className="text-gray-400">Overall security assessment</p>
                          </div>
                          
                          <div className="text-right">
                            <div className="flex items-center space-x-2">
                              {getRiskIcon(100 - scanResults.security_score)}
                              <span className="text-3xl font-bold bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent">
                                {scanResults.security_score}%
                              </span>
                            </div>
                            <p className={`text-sm font-semibold ${
                              scanResults.risk_level === 'low' ? 'text-green-400' :
                              scanResults.risk_level === 'medium' ? 'text-yellow-400' : 'text-red-400'
                            }`}>
                              {scanResults.risk_level.toUpperCase()} RISK
                            </p>
                          </div>
                        </div>

                        <div className="grid md:grid-cols-2 gap-6">
                          <div>
                            <h4 className="font-semibold mb-2 flex items-center">
                              <Shield className="w-4 h-4 mr-2" />
                              SSL Certificate
                            </h4>
                            <div className="space-y-2">
                              <div className="flex items-center">
                                <span className={`w-3 h-3 rounded-full mr-2 ${
                                  scanResults.url_data.ssl_certificate?.valid ? 'bg-green-500' : 'bg-red-500'
                                }`}></span>
                                <span className="text-sm text-gray-300">
                                  {scanResults.url_data.ssl_certificate?.valid ? 'Valid SSL' : 'SSL Issues'}
                                </span>
                              </div>
                              {scanResults.url_data.ssl_certificate?.not_after && (
                                <p className="text-xs text-gray-400">
                                  Expires: {scanResults.url_data.ssl_certificate.not_after}
                                </p>
                              )}
                            </div>
                          </div>

                          <div>
                            <h4 className="font-semibold mb-2 flex items-center">
                              <Server className="w-4 h-4 mr-2" />
                              Security Headers
                            </h4>
                            <div className="space-y-1">
                              <p className="text-sm text-gray-300">
                                Score: {scanResults.url_data.security_headers?.score?.toFixed(1)}%
                              </p>
                              <p className="text-xs text-gray-400">
                                {scanResults.url_data.security_headers?.missing_headers?.length || 0} missing headers
                              </p>
                            </div>
                          </div>

                          <div>
                            <h4 className="font-semibold mb-2 flex items-center">
                              <ExternalLink className="w-4 h-4 mr-2" />
                              Redirects
                            </h4>
                            <div className="space-y-1">
                              <p className="text-sm text-gray-300">
                                {scanResults.url_data.redirects?.redirect_count || 0} redirects
                              </p>
                              <p className="text-xs text-gray-400">
                                Final: {scanResults.url_data.redirects?.final_url || scanResults.url_data.url}
                              </p>
                            </div>
                          </div>

                          <div>
                            <h4 className="font-semibold mb-2 flex items-center">
                              <Clock className="w-4 h-4 mr-2" />
                              Response
                            </h4>
                            <div className="space-y-1">
                              <p className="text-sm text-gray-300">
                                Status: {scanResults.url_data.response?.status_code}
                              </p>
                              <p className="text-xs text-gray-400">
                                Type: {scanResults.url_data.response?.content_type || 'unknown'}
                              </p>
                            </div>
                          </div>
                        </div>

                        {scanResults.url_data.security_headers?.headers && (
                          <div className="mt-6">
                            <h4 className="font-semibold mb-3">Security Headers Analysis</h4>
                            <div className="grid grid-cols-2 gap-2 text-sm">
                              {Object.entries(scanResults.url_data.security_headers.headers).map(([header, value]) => (
                                <div key={header} className="flex justify-between">
                                  <span className="text-gray-400">{header}:</span>
                                  <span className={value === 'Not set' ? 'text-red-400' : 'text-green-400'}>
                                    {value === 'Not set' ? '❌' : '✅'}
                                  </span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  ) : (
                    <>
                      <div className="mb-6">
                        <p className="text-gray-300">
                          Found <span className="text-2xl font-bold text-blue-400">{scanResults.devices_found}</span> device(s)
                        </p>
                      </div>

                      <div className="grid gap-6">
                        {scanResults.devices.map((device, index) => (
                          <motion.div
                            key={index}
                            initial={{ opacity: 0, x: -50 }}
                            animate={{ opacity: 1, x: 0 }}
                            transition={{ duration: 0.5, delay: index * 0.1 }}
                            className="bg-white/5 backdrop-blur-md border border-white/10 rounded-xl p-6 hover:bg-white/10 transition-all duration-300"
                          >
                            <div className="flex items-start justify-between mb-4">
                              <div className="flex items-center space-x-4">
                                <div className="relative w-16 h-16">
                                  <Image
                                    src={getDeviceImage(device.device_type)}
                                    alt={getDeviceFriendlyName(device.device_type)}
                                    fill
                                    className="rounded-lg object-cover"
                                    onError={(e) => {
                                      e.target.src = '/images/devices/unknown.png'
                                    }}
                                  />
                                </div>
                                <div>
                                  <h3 className="text-xl font-bold">{getDeviceFriendlyName(device.device_type)}</h3>
                                  <p className="text-gray-400">{device.ip}</p>
                                  <p className="text-sm text-gray-500">{device.hostname || 'Unknown Hostname'}</p>
                                </div>
                              </div>
                              
                              <div className="text-right">
                                <div className="flex items-center space-x-2">
                                  {getRiskIcon(device.iot_probability)}
                                  <span className="text-2xl font-bold bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent">
                                    {device.iot_probability}%
                                  </span>
                                </div>
                                <p className="text-sm text-gray-400">IoT Probability</p>
                              </div>
                            </div>

                            <div className="grid md:grid-cols-3 gap-4">
                              <div>
                                <h4 className="font-semibold mb-2 flex items-center">
                                  <Server className="w-4 h-4 mr-2" />
                                  Open Ports
                                </h4>
                                <div className="flex flex-wrap gap-1">
                                  {device.open_ports.slice(0, 3).map((port, i) => (
                                    <span key={i} className="px-2 py-1 bg-blue-500/20 text-blue-300 text-xs rounded-full">
                                      {port.port}
                                    </span>
                                  ))}
                                  {device.open_ports.length > 3 && (
                                    <span className="px-2 py-1 bg-gray-500/20 text-gray-300 text-xs rounded-full">
                                      +{device.open_ports.length - 3}
                                    </span>
                                  )}
                                </div>
                              </div>

                              <div>
                                <h4 className="font-semibold mb-2 flex items-center">
                                  <Shield className="w-4 h-4 mr-2" />
                                  Vulnerabilities
                                </h4>
                                <span className="text-sm text-gray-400">
                                  {device.vulnerabilities.length} found
                                </span>
                              </div>

                              <div>
                                <h4 className="font-semibold mb-2 flex items-center">
                                  <Clock className="w-4 h-4 mr-2" />
                                  Device Type
                                </h4>
                                <span className="text-sm text-gray-400">{device.device_type}</span>
                              </div>

                              <div>
                                <h4 className="font-semibold mb-2 flex items-center">
                                  <Wifi className="w-4 h-4 mr-2" />
                                  MAC Address
                                </h4>
                                <span className="text-sm text-gray-400 font-mono">
                                  {device.mac || 'N/A'}
                                </span>
                              </div>
                            </div>
                          </motion.div>
                        ))}
                      </div>
                    </>
                  )}
                </div>
              </AnimatedCard>
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      <style jsx>{`
        .animate-blob {
          animation: blob 7s infinite;
        }
        .animation-delay-2000 {
          animation-delay: 2s;
        }
        .animation-delay-4000 {
          animation-delay: 4s;
        }
        @keyframes blob {
          0% {
            transform: translate(0px, 0px) scale(1);
          }
          33% {
            transform: translate(30px, -50px) scale(1.1);
          }
          66% {
            transform: translate(-20px, 20px) scale(0.9);
          }
          100% {
            transform: translate(0px, 0px) scale(1);
          }
        }
      `}</style>
    </div>
  )
}
