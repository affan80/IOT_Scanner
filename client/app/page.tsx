"use client";
import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Radar, Scan, Server, AlertTriangle, ShieldCheck } from 'lucide-react';
import Sidebar from '@/components/Sidebar';
import DeviceTable from '@/components/DeviceTable';
import DeviceModal from '@/components/DeviceModal';
import { cn } from '@/utils';

const API_BASE = 'http://127.0.0.1:5000/api';

export default function Home() {
  const [devices, setDevices] = useState([]);
  const [stats, setStats] = useState({ total_devices: 0, online_devices: 0, vulnerable_devices: 0 });
  const [loading, setLoading] = useState(false);
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [domLoaded, setDomLoaded] = useState(false);

  useEffect(() => setDomLoaded(true), []);

  const fetchDevices = async () => {
    try {
      const res = await fetch(`${API_BASE}/devices`);
      if (res.ok) setDevices(await res.json());
    } catch (e) { }
  };

  const fetchStats = async () => {
    try {
      const res = await fetch(`${API_BASE}/stats`);
      if (res.ok) setStats(await res.json());
    } catch (e) { }
  };

  const handleScan = async () => {
    setLoading(true);
    try {
      await fetch(`${API_BASE}/scan`, { method: 'POST' });
      await Promise.all([fetchDevices(), fetchStats()]);
    } catch (e) {
      console.error(e);
    } finally {
      setTimeout(() => setLoading(false), 1000);
    }
  };

  useEffect(() => {
    fetchDevices();
    fetchStats();
  }, []);

  if (!domLoaded) return null;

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
            <h1 className="text-4xl font-bold font-orbitron tracking-wide mb-2">Network Overview</h1>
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

        {/* Key Metrics */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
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
            trend="+2"
          />
        </div>


        {/* Main Sections */}
        <div className="grid grid-cols-1 gap-8">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-semibold text-gray-200">Discovered Signals</h2>
            </div>
            <DeviceTable devices={devices} onSelectDevice={setSelectedDevice} />
          </div>
        </div>
      </main>

      <div className="fixed bottom-0 right-0 p-4 pointer-events-none">
        {/* Decorative HUD element */}
        <div className="flex items-end gap-1">
          <div className="w-1 h-4 bg-[#00f0ff]/50"></div>
          <div className="w-1 h-8 bg-[#00f0ff]/50"></div>
          <div className="w-1 h-6 bg-[#00f0ff]/50"></div>
        </div>
      </div>
    </div>
  );
}

function MetricCard({ title, value, icon: Icon, color, trend }: any) {
  return (
    <div className="glass-morphism p-6 rounded-xl border border-white/5 relative overflow-hidden group">
      <div className={cn("absolute top-0 right-0 p-6 opacity-10 group-hover:opacity-20 transition-opacity transform group-hover:scale-110 duration-500", color)}>
        <Icon className="w-16 h-16" />
      </div>

      <p className="text-gray-400 text-xs uppercase tracking-widest font-semibold mb-2">{title}</p>
      <div className="flex items-end gap-3">
        <span className="text-4xl font-bold font-mono text-white">{value}</span>
        {trend && <span className="text-xs text-red-400 mb-1 font-mono">({trend})</span>}
      </div>
      <div className={cn("w-full h-1 mt-4 rounded-full bg-white/5 overflow-hidden")}>
        <motion.div
          initial={{ width: 0 }}
          animate={{ width: '60%' }}
          className={cn("h-full", color.replace('text', 'bg'))}
        />
      </div>
    </div>
  )
}
