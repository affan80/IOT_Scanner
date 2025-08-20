"use client"
import { useState } from 'react'
import { motion } from 'framer-motion'
import { Play, Zap, Shield, Wifi, Globe, Server, Terminal } from 'lucide-react'

export default function OneClickTerminal() {
  const [isExecuting, setIsExecuting] = useState(false)
  const [output, setOutput] = useState([])
  const [progress, setProgress] = useState(0)

  const API_BASE_URL = 'http://localhost:5001'

  const addOutput = (text, type = 'info') => {
    setOutput(prev => [...prev, { text, type, timestamp: new Date().toLocaleTimeString() }])
  }

  const executeOneClickScan = async () => {
    setIsExecuting(true)
    setOutput([])
    setProgress(0)
    
    const steps = [
      'Initializing network scan...',
      'Discovering devices on network...',
      'Analyzing device vulnerabilities...',
      'Generating security report...',
      'Scan complete!'
    ]

    try {
      addOutput('🚀 Starting One-Click IoT Security Scan', 'command')
      
      // Step 1: Network Discovery
      setProgress(25)
      addOutput(steps[0], 'info')
      const discoveryResponse = await fetch(`${API_BASE_URL}/api/one-click/discover`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      })
      const discoveryData = await discoveryResponse.json()
      addOutput(`✅ Found ${discoveryData.devices?.length || 0} devices`, 'success')

      // Step 2: Device Analysis
      setProgress(50)
      addOutput(steps[1], 'info')
      const analysisResponse = await fetch(`${API_BASE_URL}/api/one-click/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ devices: discoveryData.devices })
      })
      const analysisData = await analysisResponse.json()
      addOutput(`🔍 Analyzed ${analysisData.analyzed || 0} devices`, 'success')

      // Step 3: Vulnerability Scan
      setProgress(75)
      addOutput(steps[2], 'info')
      const vulnResponse = await fetch(`${API_BASE_URL}/api/one-click/vulnerabilities`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targets: analysisData.targets })
      })
      const vulnData = await vulnResponse.json()
      addOutput(`⚠️ Found ${vulnData.vulnerabilities || 0} potential issues`, 'warning')

      // Step 4: Generate Report
      setProgress(100)
      addOutput(steps[3], 'info')
      const reportResponse = await fetch(`${API_BASE_URL}/api/one-click/report`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          devices: discoveryData.devices,
          vulnerabilities: vulnData.vulnerabilities 
        })
      })
      const reportData = await reportResponse.json()
      
      addOutput('✅ One-Click Scan Complete!', 'success')
      addOutput(`📊 Report: ${reportData.summary || 'Security scan finished'}`, 'info')
      
    } catch (error) {
      addOutput(`❌ Error: ${error.message}`, 'error')
    } finally {
      setIsExecuting(false)
      setProgress(0)
    }
  }

  const quickActions = [
    {
      name: 'Quick Network Scan',
      icon: Wifi,
      command: 'network',
      color: 'text-blue-400',
      bg: 'bg-blue-500/20'
    },
    {
      name: 'Device Discovery',
      icon: Globe,
      command: 'devices',
      color: 'text-green-400',
      bg: 'bg-green-500/20'
    },
    {
      name: 'Security Audit',
      icon: Shield,
      command: 'security',
      color: 'text-red-400',
      bg: 'bg-red-500/20'
    },
    {
      name: 'Full System Scan',
      icon: Server,
      command: 'full',
      color: 'text-purple-400',
      bg: 'bg-purple-500/20'
    }
  ]

  return (
    <div className="bg-gradient-to-br from-black/60 to-green-900/30 backdrop-blur-md border border-green-500/40 rounded-xl p-6">
      <div className="flex items-center justify-between mb-6">
        <div className="flex items-center space-x-3">
          <div className="p-2 bg-green-500/20 rounded-lg">
            <Terminal className="w-6 h-6 text-green-400" />
          </div>
          <div>
            <h3 className="text-green-400 font-mono text-lg">One-Click Terminal</h3>
            <p className="text-green-600 text-sm">Execute complete security scans instantly</p>
          </div>
        </div>
      </div>

      {/* Progress Bar */}
      {isExecuting && (
        <div className="mb-4">
          <div className="flex justify-between text-green-400 text-sm mb-1">
            <span>Scanning...</span>
            <span>{progress}%</span>
          </div>
          <div className="w-full bg-black/30 rounded-full h-2">
            <motion.div 
              className="bg-green-500 h-2 rounded-full"
              initial={{ width: 0 }}
              animate={{ width: `${progress}%` }}
              transition={{ duration: 0.3 }}
            />
          </div>
        </div>
      )}

      {/* Main One-Click Button */}
      <motion.button
        onClick={executeOneClickScan}
        disabled={isExecuting}
        whileHover={{ scale: isExecuting ? 1 : 1.02 }}
        whileTap={{ scale: isExecuting ? 1 : 0.98 }}
        className="w-full mb-4 px-6 py-4 bg-gradient-to-r from-green-500/30 to-blue-500/30 text-green-400 rounded-lg font-mono font-bold text-lg hover:from-green-500/40 hover:to-blue-500/40 disabled:opacity-50 disabled:cursor-not-allowed transition-all duration-300 flex items-center justify-center space-x-2"
      >
        <Zap className={`w-5 h-5 ${isExecuting ? 'animate-pulse' : ''}`} />
        <span>{isExecuting ? 'SCANNING...' : 'ONE-CLICK SECURITY SCAN'}</span>
      </motion.button>

      {/* Quick Actions */}
      <div className="grid grid-cols-2 gap-3 mb-4">
        {quickActions.map((action) => (
          <motion.button
            key={action.command}
            onClick={() => executeOneClickScan(action.command)}
            disabled={isExecuting}
            whileHover={{ scale: isExecuting ? 1 : 1.05 }}
            className={`p-3 ${action.bg} ${action.color} rounded-lg font-mono text-sm hover:opacity-80 disabled:opacity-50 transition-all duration-200 flex items-center justify-center space-x-2`}
          >
            <action.icon className="w-4 h-4" />
            <span>{action.name}</span>
          </motion.button>
        ))}
      </div>

      {/* Terminal Output */}
      {output.length > 0 && (
        <div className="bg-black/50 border border-green-500/20 rounded-lg p-4">
          <h4 className="text-green-400 font-mono text-sm mb-2 flex items-center">
            <Terminal className="w-4 h-4 mr-2" />
            Live Terminal Output
          </h4>
          <div className="max-h-48 overflow-y-auto font-mono text-xs">
            {output.map((line, index) => (
              <div key={index} className={`mb-1 ${
                line.type === 'error' ? 'text-red-400' :
                line.type === 'success' ? 'text-green-400' :
                line.type === 'command' ? 'text-blue-400' :
                'text-green-300'
              }`}>
                <span className="text-green-600">[{line.timestamp}] </span>
                {line.text}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
