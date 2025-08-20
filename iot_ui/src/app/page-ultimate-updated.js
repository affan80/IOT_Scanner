"use client"
import React, { useState, useEffect } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Wifi, Search, Shield, Zap, Server, Smartphone, Laptop, Globe, AlertTriangle, CheckCircle, Clock, Terminal, Network, Lock, Unlock, Eye, EyeOff, Download, Upload, Settings, Activity } from 'lucide-react'
import ThemeToggle from '@/components/ui/ThemeToggle'
import BurgerMenu from '@/components/ui/BurgerMenu'
import AnimatedCard from '@/components/ui/AnimatedCard'
import GradientButton from '@/components/ui/GradientButton'
import LoadingSpinner from '@/components/ui/LoadingSpinner'
import TerminalInterface from '@/components/ui/TerminalInterface'
import OneClickTerminal from '@/components/ui/OneClickTerminal'

export default function UltimateIoTScanner() {
  const [scanResults, setScanResults] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [targetRange, setTargetRange] = useState('192.168.1.0/24')
  const [singleIP, setSingleIP] = useState('')
  const [scanType, setScanType] = useState('network')
  const [scanProgress, setScanProgress] = useState(0)
  const [activeTab, setActiveTab] = useState('scanner')
  const [networkStats, setNetworkStats] = useState(null)
  const [threatLevel, setThreatLevel] = useState('low')
  const [showTerminal, setShowTerminal] = useState(false)

  const API_BASE_URL = 'http://localhost:5001'

  // Advanced scanning with real-time updates
  const performAdvancedScan = async () => {
    setLoading(true)
    setError(null)
    setScanProgress(0)
    
    const progressInterval = setInterval(() => {
      setScanProgress(prev => Math.min(prev + 5, 95))
    }, 200)

    try {
      let endpoint = scanType === 'network' ? '/scan/advanced' : '/device/details'
      let payload = scanType === 'network' 
        ? { target: targetRange, type: 'full' }
        : { ip: singleIP }

      const response = await fetch(`${API_BASE_URL}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      })

      if (!response.ok) throw new Error('Scan failed')
      
      const data = await response.json()
      
      // Get ARP scan for MAC addresses
      const arpResponse = await fetch(`${API_BASE_URL}/scan/arp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ network: scanType === 'network' ? targetRange : singleIP + '/24' })
      })
      const arpData = await arpResponse.json()

      // Combine results
      const enhancedResults = {
        ...data,
        devices: data.devices?.map(device => ({
          ...device,
          mac: arpData.devices?.find(d => d.ip === device.ip)?.mac || 'N/A',
          vendor: arpData.devices?.find(d => d.ip === device.ip)?.vendor || 'Unknown'
        })) || [data]
      }

      setScanResults(enhancedResults)
      setScanProgress(100)
      
      // Calculate threat level
      calculateThreatLevel(enhancedResults)
      
    } catch (err) {
      setError(err.message)
    } finally {
      clearInterval(progressInterval)
      setTimeout(() => setScanProgress(0), 1000)
      setLoading(false)
    }
  }

  const calculateThreatLevel = (results) => {
    let threatScore = 0
    const devices = results.devices || [results]
    
    devices.forEach(device => {
      const vulnCount = device.vulnerabilities?.length || 0
      const openPorts = device.open_ports?.length || 0
      const highRiskPorts = device.open_ports?.filter(p => [21, 22, 23, 80, 443, 8080].includes(p.port))?.length || 0
      
      threatScore += vulnCount * 10
      threatScore += openPorts * 2
      threatScore += highRiskPorts * 5
    })

    if (threatScore > 50) setThreatLevel('high')
    else if (threatScore > 20) setThreatLevel('medium')
    else setThreatLevel('low')
  }

  const getNetworkStats = async () => {
    try {
      const response = await fetch(`${API_BASE_URL}/network/info`)
      const data = await response.json()
      setNetworkStats(data)
    } catch (error) {
      console.error('Network stats error:', error)
    }
  }

  const downloadReport = () => {
    if (!scanResults) return
    
    const report = {
      ...scanResults,
      timestamp: new Date().toISOString(),
      threat_level: threatLevel,
      network_stats: networkStats
    }
    
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `iot-security-report-${new Date().toISOString().split('T')[0]}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  useEffect(() => {
    getNetworkStats()
  }, [])

  const getThreatColor = (level) => {
    switch(level) {
      case 'high': return 'text-red-500'
      case 'medium': return 'text-yellow-500'
      case 'low': return 'text-green-500'
      default: return 'text-gray-500'
    }
  }

  const getThreatIcon = (level) => {
    switch(level) {
      case 'high': return AlertTriangle
      case 'medium': return Shield
      case 'low': return CheckCircle
      default: return Shield
    }
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-gray-900 via-purple-900 to-black text-white">
      {/* Animated Background */}
      <div className="fixed inset-0 overflow-hidden pointer-events-none">
        <div className="absolute top-0 -left-4 w-72 h-72 bg-purple-500/20 rounded-full mix-blend-multiply filter blur-xl animate-blob" />
        <div className="absolute top-0 -right-4 w-72 h-72 bg-yellow-500/20 rounded-full mix-blend-multiply filter blur-xl animate-blob animation-delay-2000" />
        <div className="absolute -bottom-8 left-20 w-72 h-72 bg-pink-500/20 rounded-full mix-blend-multiply filter blur-xl animate-blob animation-delay-4000" />
      </div>

      {/* Navigation */}
      <BurgerMenu />
      <ThemeToggle />

      <div className="relative z-10 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <motion.div
          initial={{ opacity: 0, y: -50 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8 }}
          className="text-center mb-12"
        >
          <h1 className="text-6xl font-bold mb-4 bg-gradient-to-r from-green-400 via-blue-500 to-purple-500 bg-clip-text text-transparent">
            Ultimate IoT Scanner
          </h1>
          <p className="text-xl text-gray-300 max-w-2xl mx-auto">
            Advanced network reconnaissance with terminal access and real-time threat analysis
          </p>
        </motion.div>

        {/* Tab Navigation */}
        <div className="flex justify-center mb-8">
          <div className="bg-white/10 backdrop-blur-md border border-white/20 rounded-xl p-1">
            {['scanner', 'terminal', 'analytics'].map((tab) => (
              <button
                key={tab}
                onClick={() => setActiveTab(tab)}
                className={`px-6 py-2 rounded-lg font-semibold transition-all ${
                  activeTab === tab
                    ? 'bg-gradient-to-r from-green-500 to-blue-500 text-white'
                    : 'text-gray-300 hover:text-white'
                }`}
              >
                {tab.charAt(0).toUpperCase() + tab.slice(1)}
              </button>
            ))}
          </div>
        </div>

        {/* Main Content */}
        <AnimatePresence mode="wait">
          {activeTab === 'scanner' && (
            <motion.div
              key="scanner"
              initial={{ opacity: 0, x: -50 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 50 }}
            >
              {/* Network Stats */}
              {networkStats && (
                <AnimatedCard className="mb-8">
                  <div className="p-6">
                    <h2 className="text-2xl font-bold mb-4 flex items-center">
                      <Network className="w-6 h-6 mr-2 text-blue-400" />
                      Network Overview
                    </h2>
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                      <div className="text-center">
                        <div className="text-3xl font-bold text-green-400">
                          {Object.keys(networkStats.interfaces || {}).length}
                        </div>
                        <div className="text-gray-400">Interfaces</div>
                      </div>
                      <div className="text-center">
                        <div className={`text-3xl font-bold ${getThreatColor(threatLevel)}`}>
                          {threatLevel.toUpperCase()}
                        </div>
                        <div className="text-gray-400">Threat Level</div>
                      </div>
                      <div className="text-center">
                        <div className="text-3xl font-bold text-purple-400">
                          {scanResults?.devices_found || 0}
                        </div>
                        <div className="text-gray-400">Devices Found</div>
                      </div>
                    </div>
                  </div>
                </AnimatedCard>
              )}

              {/* Scan Configuration */}
              <AnimatedCard className="mb-8">
                <div className="p-8">
                  <h2 className="text-3xl font-bold mb-6 flex items-center">
                    <Search className="w-8 h-8 mr-3 text-blue-400" />
                    Advanced Scan Configuration
                  </h2>
                  
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mb-6">
                    <div>
                      <label className="block text-sm font-medium mb-3">Scan Type</label>
                      <div className="flex space-x-4">
                        <label className="flex items-center">
                          <input
                            type="radio"
                            value="network"
                            checked={scanType === 'network'}
                            onChange={(e) => setScanType(e.target.value)}
                            className="mr-2"
                          />
                          <span className="text-gray-300">Network Range</span>
                        </label>
                        <label className="flex items-center">
                          <input
                            type="radio"
                            value="single"
                            checked={scanType === 'single'}
                            onChange={(e) => setScanType(e.target.value)}
                            className="mr-2"
                          />
                          <span className="text-gray-300">Single Device</span>
                        </label>
                      </div>
                    </div>
                    
                    <div>
                      <label className="block text-sm font-medium mb-3">Threat Level</label>
                      <div className={`flex items-center space-x-2 ${getThreatColor(threatLevel)}`}>
                        {React.createElement(getThreatIcon(threatLevel), { className: "w-5 h-5" })}
                        <span className="font-bold">{threatLevel.toUpperCase()}</span>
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
                      />
                    </div>
                  ) : (
                    <div className="mb-6">
                      <label className="block text-sm font-medium mb-3">IP Address</label>
                      <input
                        type="text"
                        value={singleIP}
                        onChange={(e) => setSingleIP(e.target.value)}
                        className="w-full px-4 py-3 bg-white/10 border border-white/20 rounded-xl focus:outline-none focus:border-blue-400 transition-colors"
                        placeholder="e.g., 192.168.1.100"
                      />
                    </div>
                  )}

                  <div className="flex space-x-4">
                    <GradientButton
                      onClick={performAdvancedScan}
                      disabled={loading}
                      variant="primary"
                      className="flex-1"
                    >
                      {loading ? 'Scanning...' : 'Start Advanced Scan'}
                    </GradientButton>
                    
                    <GradientButton
                      onClick={downloadReport}
                      disabled={!scanResults}
                      variant="secondary"
                    >
                      <Download className="w-4 h-4 mr-2" />
                      Export Report
                    </GradientButton>
                  </div>

                  {scanProgress > 0 && (
                    <div className="mt-4">
                      <div className="flex justify-between text-sm text-gray-400 mb-1">
                        <span>Scan Progress</span>
                        <span>{scanProgress}%</span>
                      </div>
                      <div className="w-full bg-gray-700 rounded-full h-2">
                        <div
                          className="bg-gradient-to-r from-green-400 to-blue-500 h-2 rounded-full transition-all duration-300"
                          style={{ width: `${scanProgress}%` }}
                        />
                      </div>
                    </div>
                  )}
                </div>
              </AnimatedCard>

              {/* Results */}
              {scanResults && (
                <AnimatedCard delay={0.4}>
                  <div className="p-8">
                    <h2 className="text-3xl font-bold mb-6 flex items-center">
                      <Shield className="w-8 h-8 mr-3 text-green-400" />
                      Scan Results - {scanResults.devices_found} Devices Found
                    </h2>
                    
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
                              <div className="p-3 bg-gradient-to-r from-green-500 to-blue-500 rounded-xl">
                                {device.mac && device.mac.startsWith('B8:27:EB') ? <Server className="w-6 h-6" /> :
                                 device.mac && device.mac.startsWith('E4:5F:01') ? <Wifi className="w-6 h-6" /> :
                                 <Globe className="w-6 h-6" />}
                              </div>
                              <div>
                                <h3 className="text-xl font-bold">{device.ip}</h3>
                                <p className="text-gray-400">{device.hostname || 'Unknown'}</p>
                                <p className="text-sm text-gray-500">MAC: {device.mac || 'N/A'}</p>
                                <p className="text-sm text-gray-500">Vendor: {device.vendor || 'Unknown'}</p>
                              </div>
                            </div>
                            
                            <div className="text-right">
                              <div className="flex items-center space-x-2">
                                {device.iot_probability >= 80 ? <AlertTriangle className="w-5 h-5 text-red-500" /> :
                                 device.iot_probability >= 50 ? <Shield className="w-5 h-5 text-yellow-500" /> :
                                 <CheckCircle className="w-5 h-5 text-green-500" />}
                                <span className="text-2xl font-bold bg-gradient-to-r from-green-400 to-blue-500 bg-clip-text text-transparent">
                                  {device.iot_probability || 0}%
                                </span>
                              </div>
                              <p className="text-sm text-gray-400">IoT Probability</p>
                            </div>
                          </div>

                          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                            <div>
                              <h4 className="font-semibold mb-2 flex items-center">
                                <Zap className="w-4 h-4 mr-2" />
                                Open Ports ({device.open_ports?.length || 0})
                              </h4>
                              <div className="flex flex-wrap gap-1">
                                {device.open_ports?.slice(0, 5).map((port, i) => (
                                  <span key={i} className="px-2 py-1 bg-green-500/20 text-green-300 text-xs rounded-full">
                                    {port.port}
                                  </span>
                                ))}
                                {device.open_ports?.length > 5 && (
                                  <span className="px-2 py-1 bg-gray-500/20 text-gray-300 text-xs rounded-full">
                                    +{device.open_ports.length - 5}
                                  </span>
                                )}
                              </div>
                            </div>

                            <div>
                              <h4 className="font-semibold mb-2 flex items-center">
                                <Lock className="w-4 h-4 mr-2" />
                                Vulnerabilities ({device.vulnerabilities?.length || 0})
                              </h4>
                              <div className="space-y-1">
                                {device.vulnerabilities?.slice(0, 3).map((vuln, i) => (
                                  <div key={i} className={`p-1 rounded text-xs ${
                                    vuln.severity === 'high' ? 'bg-red-500/20 text-red-300' :
                                    vuln.severity === 'medium' ? 'bg-yellow-500/20 text-yellow-300' :
                                    'bg-green-500/20 text-green-300'
                                  }`}>
                                    {vuln.type}
                                  </div>
                                ))}
                              </div>
                            </div>

                            <div>
                              <h4 className="font-semibold mb-2 flex items-center">
                                <Activity className="w-4 h-4 mr-2" />
                                OS Detection
                              </h4>
                              <p className="text-sm text-gray-400">{device.os || 'Unknown'}</p>
                            </div>
                          </div>
                        </motion.div>
                      ))}
                    </div>
                  </div>
                </AnimatedCard>
              )}
            </motion.div>
          )}

          {activeTab === 'terminal' && (
            <motion.div
              key="terminal"
              initial={{ opacity: 0, x: -50 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 50 }}
            >
              <TerminalInterface />
            </motion.div>
          )}

          {activeTab === 'analytics' && (
            <motion.div
              key="analytics"
              initial={{ opacity: 0, x: -50 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 50 }}
            >
              <AnimatedCard>
                <div className="p-8">
                  <h2 className="text-3xl font-bold mb-6 flex items-center">
                    <Activity className="w-8 h-8 mr-3 text-purple-400" />
                    Security Analytics
                  </h2>
                  
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
                    <div className="text-center p-6 bg-gradient-to-r from-red-500/20 to-red-600/20 rounded-xl">
                      <AlertTriangle className="w-12 h-12 text-red-400 mx-auto mb-2" />
                      <div className="text-3xl font-bold text-red-400">0</div>
                      <div className="text-gray-300">Critical Threats</div>
                    </div>
                    
                    <div className="text-center p-6 bg-gradient-to-r from-yellow-500/20 to-yellow-600/20 rounded-xl">
                      <Shield className="w-12 h-12 text-yellow-400 mx-auto mb-2" />
                      <div className="text-3xl font-bold text-yellow-400">0</div>
                      <div className="text-gray-300">Medium Risks</div>
                    </div>
                    
                    <div className="text-center p-6 bg-gradient-to-r from-green-500/20 to-green-600/20 rounded-xl">
                      <CheckCircle className="w-12 h-12 text-green-400 mx-auto mb-2" />
                      <div className="text-3xl font-bold text-green-400">0</div>
                      <div className="text-gray-300">Low Risks</div>
                    </div>
                    
                    <div className="text-center p-6 bg-gradient-to-r from-blue-500/20 to-blue-600/20 rounded-xl">
                      <Server className="w-12 h-12 text-blue-400 mx-auto mb-2" />
                      <div className="text-3xl font-bold text-blue-400">
                        {scanResults?.devices_found || 0}
                      </div>
                      <div className="text-gray-300">Total Devices</div>
                    </div>
                  </div>
                </div>
              </AnimatedCard>
            </motion.div>
          )}
        </AnimatePresence>

        {/* One-Click Terminal Section */}
        <div className="mt-12">
          <div className="text-center mb-8">
            <h2 className="text-3xl font-bold text-green-400 font-mono mb-2">One-Click Security Scan</h2>
            <p className="text-green-600 font-mono">Execute complete IoT security assessments with a single click</p>
          </div>
          <OneClickTerminal />
        </div>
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
