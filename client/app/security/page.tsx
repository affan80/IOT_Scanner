"use client";
import React from 'react';
import { motion } from 'framer-motion';
import { Shield, Lock, Unlock, AlertTriangle, Fingerprint, Activity, Globe, Wifi } from 'lucide-react';
import Sidebar from '@/components/Sidebar';
import { cn } from '@/utils';

export default function SecurityPage() {
    return (
        <div className="flex min-h-screen bg-[#030014] text-white selection:bg-[#00f0ff]/30">
            <Sidebar />

            <main className="flex-1 p-8 lg:p-12 space-y-8 overflow-y-auto max-h-screen">
                {/* Header */}
                <div className="flex items-center justify-between mb-8">
                    <div>
                        <h1 className="text-4xl font-bold font-orbitron tracking-wide mb-2 flex items-center gap-3">
                            <Shield className="w-10 h-10 text-emerald-400" />
                            System Security
                        </h1>
                        <p className="text-gray-400">Real-time threat monitoring and perimeter defense status.</p>
                    </div>
                    <div className="flex items-center gap-3 px-4 py-2 bg-emerald-500/10 border border-emerald-500/30 rounded-full">
                        <div className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></div>
                        <span className="text-emerald-400 text-sm font-bold tracking-widest">SYSTEM SECURE</span>
                    </div>
                </div>

                {/* Status Grid */}
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
                    <SecurityCard
                        title="Firewall"
                        status="Active"
                        value="99.9%"
                        icon={Lock}
                        color="emerald"
                    />
                    <SecurityCard
                        title="Encryption"
                        status="AES-256"
                        value="Enabled"
                        icon={Fingerprint}
                        color="blue"
                    />
                    <SecurityCard
                        title="Intrusion Detection"
                        status="Monitoring"
                        value="0 Threats"
                        icon={Activity}
                        color="purple"
                    />
                    <SecurityCard
                        title="Network Gate"
                        status="WPA3"
                        value="Locked"
                        icon={Wifi}
                        color="emerald"
                    />
                </div>

                {/* Threat Map / Logs */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-8 h-[500px]">

                    {/* Visualizer */}
                    <div className="lg:col-span-2 glass-morphism rounded-xl border border-white/5 p-6 relative overflow-hidden flex items-center justify-center">
                        <div className="absolute inset-0 bg-[url('https://upload.wikimedia.org/wikipedia/commons/e/ec/World_map_blank_without_borders.svg')] bg-center bg-no-repeat opacity-5 bg-contain"></div>
                        <div className="relative z-10 text-center">
                            <Globe className="w-24 h-24 text-[#00f0ff]/20 mx-auto mb-4 animate-pulse" />
                            <h3 className="text-xl font-orbitron text-[#00f0ff] tracking-widest">GLOBAL THREAT MAP</h3>
                            <p className="text-xs text-gray-500 mt-2">NO EXTERNAL INTRUSIONS DETECTED</p>
                        </div>

                        {/* Decorative scanning circle */}
                        <motion.div
                            animate={{ scale: [1, 2], opacity: [0.5, 0] }}
                            transition={{ duration: 3, repeat: Infinity }}
                            className="absolute rounded-full border border-[#00f0ff]/30 w-32 h-32"
                        />
                    </div>

                    {/* Live Log */}
                    <div className="glass-morphism rounded-xl border border-white/5 p-6 flex flex-col font-mono text-xs">
                        <h3 className="text-gray-400 uppercase tracking-widest mb-4 flex items-center gap-2">
                            <Activity className="w-4 h-4" /> Live Events
                        </h3>
                        <div className="flex-1 overflow-auto space-y-3 pr-2 custom-scrollbar">
                            {[...Array(10)].map((_, i) => (
                                <div key={i} className="flex gap-3 pb-3 border-b border-white/5 last:border-0 opacity-70 hover:opacity-100 transition-opacity">
                                    <span className="text-gray-500 whitespace-nowrap">{(10 + i)}:{randomTime()}</span>
                                    <div>
                                        <span className={`block font-bold ${i === 0 ? 'text-emerald-400' : 'text-blue-400'}`}>
                                            {i === 0 ? 'SYSTEM CHECK COMPLETE' : 'PACKET FILTERED'}
                                        </span>
                                        <span className="text-gray-400">
                                            {i === 0 ? 'Integrity verified. No anomalies.' : `Source: 192.168.1.${100 + i} -> Blocked inbound traffic.`}
                                        </span>
                                    </div>
                                </div>
                            ))}
                        </div>
                    </div>
                </div>

                {/* Bottom Stats */}
                <div className="glass-morphism rounded-xl p-8 border border-white/5 flex items-center justify-between">
                    <div>
                        <h3 className="text-lg font-bold text-white mb-1">Defense Grade</h3>
                        <p className="text-gray-400 text-sm">Overall security posture assessment.</p>
                    </div>
                    <div className="flex items-end gap-2">
                        <span className="text-5xl font-bold font-orbitron text-emerald-400">A+</span>
                        <span className="text-emerald-500 mb-1">98/100</span>
                    </div>
                </div>

            </main>
        </div>
    );
}

function SecurityCard({ title, status, value, icon: Icon, color }: any) {
    const colorClasses: any = {
        emerald: "text-emerald-400 border-emerald-500/30 bg-emerald-500/5",
        blue: "text-blue-400 border-blue-500/30 bg-blue-500/5",
        purple: "text-purple-400 border-purple-500/30 bg-purple-500/5",
        red: "text-red-400 border-red-500/30 bg-red-500/5",
    };

    return (
        <div className={`p-6 rounded-xl border backdrop-blur-sm ${colorClasses[color]} relative overflow-hidden group transition-all hover:scale-[1.02]`}>
            <div className="flex justify-between items-start mb-4">
                <Icon className="w-8 h-8 opacity-80" />
                <span className="text-[10px] uppercase tracking-widest font-bold border px-2 py-1 rounded border-current opacity-60">
                    {status}
                </span>
            </div>
            <div>
                <h3 className="text-gray-400 text-xs uppercase tracking-widest mb-1">{title}</h3>
                <p className="text-2xl font-bold font-orbitron">{value}</p>
            </div>

            {/* Glow effect */}
            <div className="absolute -bottom-10 -right-10 w-24 h-24 bg-current opacity-20 blur-2xl rounded-full group-hover:opacity-30 transition-opacity"></div>
        </div>
    );
}

function randomTime() {
    return Math.floor(Math.random() * 60).toString().padStart(2, '0');
}
