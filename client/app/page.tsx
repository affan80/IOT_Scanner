"use client";
import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Radar, Scan, Server, AlertTriangle, ShieldCheck, Activity, Wifi, Bluetooth } from 'lucide-react';
import Sidebar from '@/components/Sidebar';
import DeviceTable from '@/components/DeviceTable';
import DeviceModal from '@/components/DeviceModal';
import { cn } from '@/utils';
import { io } from 'socket.io-client';

const API_BASE = 'http://localhost:5001';
const socket = io(API_BASE);

export default function Home() {
  const [devices, setDevices] = useState<any[]>([]);
  const [stats, setStats] = useState({ total_devices: 0, online_devices: 0, vulnerable_devices: 0 });
  const [loading, setLoading] = useState(false);
  const [scanStatus, setScanStatus] = useState('');
  const [selectedDevice, setSelectedDevice] = useState<any>(null);
  const [trafficRate, setTrafficRate] = useState(0);
  const [isServerDown, setIsServerDown] = useState(false);

  const [tools, setTools] = useState<any[]>([]);

  const handleToggleTool = (toolName: string, currentStatus: string) => {
    const action = (currentStatus === 'STANDBY' || currentStatus === 'MISSING' || currentStatus.includes('ERROR')) ? 'start' : 'stop';
    socket.emit('toggle_tool', { name: toolName, action });
  };

  useEffect(() => {
    const initData = async () => {
      try {
        const [devRes, statsRes] = await Promise.all([
          fetch(`${API_BASE}/api/devices`).catch(() => null),
          fetch(`${API_BASE}/api/stats`).catch(() => null)
        ]);

        if (devRes && devRes.ok) {
          const devData = await devRes.json();
          setDevices(devData);
          setIsServerDown(false);
        } else {
          setIsServerDown(true);
        }

        if (statsRes && statsRes.ok) {
          const statsData = await statsRes.json();
          setStats(statsData);
        }
      } catch (err) {
        console.error("Connectivity error:", err);
        setIsServerDown(true);
      }
    };

    initData();

    // Socket Listeners
    socket.on('connect', () => {
      console.log('Connected to backend');
      setIsServerDown(false);
    });

    socket.on('connect_error', () => {
      setIsServerDown(true);
    });

    socket.on('scan_status', (data) => {
      setScanStatus(data.message);
    });

    socket.on('scan_complete', async (data) => {
      setDevices(data.devices);
      setLoading(false);
      setScanStatus('');

      if (isServerDown) return;

      try {
        const res = await fetch(`${API_BASE}/api/stats`);
        if (res && res.ok) {
          const statsData = await res.json();
          setStats(statsData);
        }
      } catch (err) {
        console.error("Error updating stats:", err);
      }
    });

    socket.on('traffic_data', (packet) => {
      setTrafficRate(prev => prev + 1);
    });

    socket.on('new_device_discovered', (device) => {
      // Add newly discovered device to the list
      setDevices((prevDevices) => {
        const exists = prevDevices.some((d) => d.mac === device.mac);
        if (!exists) {
          return [...prevDevices, device];
        }
        return prevDevices;
      });

      // Refresh stats
      fetch(`${API_BASE}/api/stats`)
        .then(res => res.ok ? res.json() : null)
        .then(data => data && setStats(data))
        .catch(() => { });
    });

    socket.on('tools_update', (updatedTools) => {
      formatTools(updatedTools);
    });

    const formatTools = (rawTools: any) => {
      const toolIcons: any = {
        'Nmap': { icon: Radar, color: 'text-green-500' },
        'Wireshark (Sniffer)': { icon: Activity, color: 'text-blue-500' },
        'Kismet': { icon: Wifi, color: 'text-yellow-500' },
        'BlueHydra': { icon: Bluetooth, color: 'text-indigo-500' }
      };

      const formatted = Object.entries(rawTools).map(([name, info]: [string, any]) => ({
        name,
        status: info.status,
        ...toolIcons[name]
      }));
      setTools(formatted);
    };

    fetch(`${API_BASE}/api/tools`)
      .then(res => res.json())
      .then(formatTools)
      .catch(err => console.error("Error fetching tools:", err));



    return () => {
      socket.off('scan_status');
      socket.off('scan_complete');
      socket.off('traffic_data');
      socket.off('new_device_discovered');
      socket.off('tools_update');
    };
  }, []);

  // Reset traffic rate counter visual effect
  useEffect(() => {
    const interval = setInterval(() => setTrafficRate(0), 1000);
    return () => clearInterval(interval);
  }, []);

  const handleScan = () => {
    setLoading(true);
    socket.emit('start_scan');
  };

  return (
    <div className="flex min-h-screen bg-[#030014] text-white selection:bg-[#00f0ff]/30">
      <Sidebar />

      <main className="flex-1 p-8 lg:p-12 space-y-8 overflow-y-auto max-h-screen relative">
        <AnimatePresence>
          {selectedDevice && (
            <DeviceModal device={selectedDevice} onClose={() => setSelectedDevice(null)} />
          )}
        </AnimatePresence>

        {/* Header */}
        <div className="flex flex-col md:flex-row justify-between items-start md:items-end gap-6 mb-12">
          <div>
            <div className="flex items-center gap-3 mb-2">
              <h1 className="text-4xl font-bold font-orbitron tracking-wide">Network Overview</h1>
              {isServerDown && (
                <span className="px-3 py-1 bg-red-500/20 border border-red-500/50 text-red-500 text-[10px] font-bold rounded-full animate-pulse">
                  BACKEND OFFLINE
                </span>
              )}
            </div>
            <p className="text-gray-400">Manage and monitor IoT assets within the local perimeter.</p>
          </div>
          <motion.button
            whileHover={{ scale: 1.02 }}
            whileTap={{ scale: 0.98 }}
            onClick={handleScan}
            disabled={loading}
            className="relative group overflow-hidden px-8 py-3 bg-[#00f0ff]/10 border border-[#00f0ff]/50 rounded text-[#00f0ff] font-bold font-orbitron tracking-widest hover:bg-[#00f0ff]/20 transition-all shadow-[0_0_20px_rgba(0,240,255,0.15)] hover:shadow-[0_0_30px_rgba(0,240,255,0.3)] disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <span className="flex items-center gap-3 relative z-10">
              {loading ? <Scan className="animate-spin" /> : <Radar />}
              {loading ? 'SCANNING...' : 'INITIATE SCAN'}
            </span>
            <div className="absolute inset-0 bg-gradient-to-r from-transparent via-[#00f0ff]/20 to-transparent -translate-x-full group-hover:animate-shimmer" />
          </motion.button>
        </div>

        {/* Scanning Status Overlay */}
        <AnimatePresence>
          {loading && (
            <motion.div
              initial={{ opacity: 0, y: -20 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -20 }}
              className="bg-[#00f0ff]/10 border border-[#00f0ff]/30 p-4 rounded-lg text-center font-mono text-[#00f0ff] mb-6"
            >
              <Activity className="w-5 h-5 inline-block mr-2 animate-pulse" />
              {scanStatus}
              {scanStatus.includes('discovery') && (
                <p className="text-[10px] text-[#00f0ff]/50 mt-1 uppercase tracking-tighter italic">
                  Note: Discovery can take up to 60s. Ensure backend is running with sudo for fastest results.
                </p>
              )}
            </motion.div>
          )}
        </AnimatePresence>

        {/* Key Metrics */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
          <MetricCard
            title="Total Assets"
            value={stats.total_devices}
            icon={Server}
            color="text-[#00f0ff]"
          />
          <MetricCard
            title="Active Targets"
            value={stats.online_devices}
            icon={ShieldCheck}
            color="text-emerald-400"
          />
          <MetricCard
            title="Critical Risks"
            value={stats.vulnerable_devices}
            icon={AlertTriangle}
            color="text-red-500"
            trend={stats.vulnerable_devices > 0 ? `+${stats.vulnerable_devices}` : undefined}
          />
          <MetricCard
            title="Live Packet/s"
            value={trafficRate}
            icon={Activity}
            color="text-orange-400"
          />
        </div>

        {/* Tool Status Bar */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {tools.map(tool => (
            <button
              key={tool.name}
              onClick={() => handleToggleTool(tool.name, tool.status)}
              className={cn(
                "glass-morphism p-3 rounded-lg border flex items-center gap-3 transition-all text-left group",
                tool.status === 'ACTIVE' || tool.status === 'RUNNING' ? "border-[#00f0ff]/30 bg-[#00f0ff]/5" : "border-white/5 hover:bg-white/5"
              )}
            >
              <tool.icon className={cn(
                "w-5 h-5 transition-transform group-hover:scale-110",
                tool.status === 'ACTIVE' || tool.status === 'RUNNING' ? tool.color : "text-gray-600"
              )} />
              <div>
                <div className="text-xs text-gray-400 uppercase font-bold">{tool.name}</div>
                <div className={cn(
                  "text-[10px] font-mono tracking-widest flex items-center gap-1",
                  tool.status === 'ACTIVE' || tool.status === 'RUNNING' ? "text-emerald-400" :
                    tool.status === 'STANDBY' ? "text-gray-500" : "text-red-500"
                )}>
                  {(tool.status === 'ACTIVE' || tool.status === 'RUNNING') && <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />}
                  {tool.status}
                </div>
              </div>
            </button>
          ))}
        </div>

        {/* Dependency Helper */}
        {tools.filter(t => t.status.includes('NOT INSTALLED') || t.status === 'MISSING').map(missingTool => (
          <motion.div
            key={`missing-${missingTool.name}`}
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            className="mt-4 overflow-hidden"
          >
            <div className="p-4 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
              <div className="flex items-center gap-2 text-yellow-500 font-bold text-[10px] uppercase tracking-widest mb-2">
                <AlertTriangle className="w-4 h-4" /> Dependency Required: {missingTool.name}
              </div>
              <p className="text-xs text-gray-400 mb-3">Professional {missingTool.name.includes('Kismet') ? 'WiFi' : 'Bluetooth'} auditing requires the full binary. Run this command:</p>
              <div className="bg-black/40 p-3 rounded font-mono text-[11px] text-[#00f0ff] border border-[#00f0ff]/20 flex justify-between items-center group">
                <code>{missingTool.name === 'Kismet' ? 'brew install kismet' : 'brew install blueutil'}</code>
                <kbd className="text-[9px] bg-white/5 px-1.5 py-0.5 rounded text-gray-400 opacity-50">CMD+C</kbd>
              </div>
            </div>
          </motion.div>
        ))}


        {/* Main Sections */}
        <div className="grid grid-cols-1 gap-8">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-semibold text-gray-200">Discovered Signals</h2>
              <div className="text-xs text-gray-500 font-mono">
                Real-time Data Stream: <span className="text-emerald-500">ACTIVE</span>
              </div>
            </div>
            <DeviceTable devices={devices} onSelectDevice={setSelectedDevice} />
          </div>
        </div>
      </main>

    </div>
  );
}

function MetricCard({ title, value, icon: Icon, color, trend }: any) {
  return (
    <div className="glass-morphism p-6 rounded-xl border border-white/5 relative overflow-hidden group hover:bg-white/[0.02] transition-colors">
      <div className={cn("absolute top-0 right-0 p-6 opacity-5 group-hover:opacity-10 transition-opacity transform group-hover:scale-110 duration-500", color)}>
        <Icon className="w-20 h-20" />
      </div>

      <div className="mb-4">
        <p className="text-gray-400 text-xs uppercase tracking-widest font-bold">{title}</p>
      </div>

      <div className="flex items-end gap-3">
        <span className="text-4xl font-bold font-mono text-white tracking-tighter">{value}</span>
        {trend && <span className="text-xs text-red-400 mb-1 font-mono">{trend}</span>}
      </div>
    </div>
  )
}
