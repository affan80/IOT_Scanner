"use client"
import { useState, useEffect } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Terminal, Play, Square, Copy, Download, Eye, EyeOff, Shield, Zap, Wifi, Globe, Server } from 'lucide-react'

export default function TerminalInterface() {
  const [terminalOutput, setTerminalOutput] = useState([])
  const [isScanning, setIsScanning] = useState(false)
  const [scanType, setScanType] = useState('fast')
  const [target, setTarget] = useState('192.168.1.0/24')
  const [showAdvanced, setShowAdvanced] = useState(false)
  const [networkInfo, setNetworkInfo] = useState(null)
  const [scanResults, setScanResults] = useState(null)

  const API_BASE_URL = 'http://localhost:5001'

  const scanTypes = {
    fast: { name: 'Fast Scan', description: 'Quick network discovery', icon: Zap },
    full: { name: 'Full Scan', description: 'Comprehensive analysis', icon: Shield },
    stealth: { name: 'Stealth Scan', description: 'Undetectable scanning', icon: EyeOff },
    intense: { name: 'Intense Scan', description: 'Deep vulnerability assessment', icon: Server }
  }

  const addTerminalLine = (text, type = 'info') => {
    setTerminalOutput(prev => [...prev, { text, type, timestamp: new Date().toLocaleTimeString() }])
  }

  const executeTerminalCommand = async (command, args = []) => {
    try {
      addTerminalLine(`$ ${command} ${args.join(' ')}`, 'command')
      
      const response = await fetch(`${API_BASE_URL}/terminal/command`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command, args })
      })
      
      const data = await response.json()
      
      if (data.success) {
        addTerminalLine(data.output || 'Command executed successfully', 'success')
      } else {
        addTerminalLine(data.error || 'Command failed', 'error')
      }
      
      return data
    } catch (error) {
      addTerminalLine(`Error: ${error.message}`, 'error')
    }
  }

  const getNetworkInfo = async () => {
    try {
      addTerminalLine('Gathering network information...', 'info')
      const response = await fetch(`${API_BASE_URL}/network/info`)
      const data = await response.json()
      setNetworkInfo(data)
      addTerminalLine('Network information retrieved', 'success')
    } catch (error) {
      addTerminalLine(`Network info error: ${error.message}`, 'error')
    }
  }

  const startAdvancedScan = async () => {
    setIsScanning(true)
    setTerminalOutput([])
    setScanResults(null)
    
    addTerminalLine(`Starting ${scanTypes[scanType].name} on ${target}`, 'info')
    
    try {
      // Get network info first
      await getNetworkInfo()
      
      // Execute ARP scan
      addTerminalLine('Performing ARP scan for MAC addresses...', 'info')
      const arpResponse = await fetch(`${API_BASE_URL}/scan/arp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ network: target })
      })
      const arpData = await arpResponse.json()
      
      // Execute advanced nmap scan
      addTerminalLine('Executing nmap scan...', 'info')
      const scanResponse = await fetch(`${API_BASE_URL}/scan/advanced`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target, type: scanType })
      })
      const scanData = await scanResponse.json()
      
      // Get detailed device info
      addTerminalLine('Analyzing devices...', 'info')
      const detailedDevices = []
      for (const device of scanData) {
        const detailResponse = await fetch(`${API_BASE_URL}/device/details`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ip: device.ip })
        })
        const detailData = await detailResponse.json()
        detailedDevices.push(detailData)
      }
      
      setScanResults({
        scan_time: new Date().toISOString(),
        target: target,
        scan_type: scanType,
        devices_found: detailedDevices.length,
        devices: detailedDevices,
        arp_devices: arpData.devices || []
      })
      
      addTerminalLine(`Scan complete! Found ${detailedDevices.length} devices`, 'success')
      
    } catch (error) {
      addTerminalLine(`Scan error: ${error.message}`, 'error')
    } finally {
      setIsScanning(false)
    }
  }

  const downloadResults = () => {
    if (!scanResults) return
    
    const dataStr = JSON.stringify(scanResults, null, 2)
    const dataBlob = new Blob([dataStr], { type: 'application/json' })
    const url = URL.createObjectURL(dataBlob)
    const link = document.createElement('a')
    link.href = url
    link.download = `iot-scan-${new Date().toISOString().split('T')[0]}.json`
    link.click()
    URL.revokeObjectURL(url)
  }

  const copyToClipboard = (text) => {
    navigator.clipboard.writeText(text)
    addTerminalLine('Results copied to clipboard', 'success')
  }

  useEffect(() => {
    getNetworkInfo()
  }, [])

  return (
    <div className="bg-black/50 backdrop-blur-md border border-green-500/30 rounded-xl p-6">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center space-x-2">
          <Terminal className="w-5 h-5 text-green-400" />
          <h3 className="text-green-400 font-mono">Terminal Interface</h3>
        </div>
        <div className="flex space-x-2">
          <button
            onClick={() => setShowAdvanced(!showAdvanced)}
            className="px-3 py-1 bg-green-500/20 text-green-400 rounded text-sm hover:bg-green-500/30"
          >
            {showAdvanced ? 'Simple' : 'Advanced'}
          </button>
          <button
            onClick={downloadResults}
            disabled={!scanResults}
            className="px-3 py-1 bg-blue-500/20 text-blue-400 rounded text-sm hover:bg-blue-500/30 disabled:opacity-50"
          >
            <Download className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Scan Configuration */}
      <div className="mb-4 space-y-3">
        <div className="flex space-x-3">
          <input
            type="text"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="192.168.1.0/24"
            className="flex-1 px-3 py-2 bg-black/30 border border-green-500/30 rounded text-green-400 placeholder-green-600 font-mono text-sm"
          />
          <select
            value={scanType}
            onChange={(e) => setScanType(e.target.value)}
            className="px-3 py-2 bg-black/30 border border-green-500/30 rounded text-green-400 font-mono text-sm"
          >
            {Object.entries(scanTypes).map(([key, { name, icon: Icon }]) => (
              <option key={key} value={key}>{name}</option>
            ))}
          </select>
        </div>
        
        <button
          onClick={startAdvancedScan}
          disabled={isScanning}
          className="w-full px-4 py-2 bg-green-500/20 text-green-400 rounded font-mono text-sm hover:bg-green-500/30 disabled:opacity-50 flex items-center justify-center"
        >
          {isScanning ? (
            <>
              <Square className="w-4 h-4 mr-2 animate-spin" />
              STOP SCAN
            </>
          ) : (
            <>
              <Play className="w-4 h-4 mr-2" />
              START {scanTypes[scanType].name.toUpperCase()}
            </>
          )}
        </button>
      </div>

      {/* Network Info */}
      {networkInfo && (
        <div className="mb-4 p-3 bg-black/30 border border-green-500/20 rounded">
          <h4 className="text-green-400 font-mono text-sm mb-2">Network Information</h4>
          <div className="text-green-600 font-mono text-xs">
            {Object.entries(networkInfo.interfaces || {}).map(([iface, info]) => (
              <div key={iface}>
                {iface}: {info.ipv4?.[0]?.addr || 'N/A'} ({info.mac || 'N/A'})
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Terminal Output */}
      <div className="bg-black/50 border border-green-500/20 rounded p-3 h-64 overflow-y-auto font-mono text-xs">
        {terminalOutput.map((line, index) => (
          <div
            key={index}
            className={`mb-1 ${
              line.type === 'error' ? 'text-red-400' :
              line.type === 'success' ? 'text-green-400' :
              line.type === 'command' ? 'text-blue-400' :
              'text-green-300'
            }`}
          >
            <span className="text-green-600">[{line.timestamp}] </span>
            {line.text}
          </div>
        ))}
      </div>

      {/* Scan Results */}
      {scanResults && (
        <div className="mt-4 p-3 bg-black/30 border border-green-500/20 rounded">
          <h4 className="text-green-400 font-mono text-sm mb-2">Scan Results</h4>
          <div className="text-green-600 font-mono text-xs">
            <div>Devices Found: {scanResults.devices_found}</div>
            <div>Scan Type: {scanResults.scan_type}</div>
            <div>Target: {scanResults.target}</div>
          </div>
        </div>
      )}
    </div>
  )
}
