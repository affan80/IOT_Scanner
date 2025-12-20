"use client";
import React from 'react';
import { motion } from 'framer-motion';
import { X, Shield, Activity, Terminal, Lock, Globe } from 'lucide-react';
import { cn } from '@/utils';

interface Device {
    ip: string;
    mac: string;
    hostname: string;
    vendor: string;
    type: string;
    status: string;
    risk_score: number;
}

interface ModalProps {
    device: Device | null;
    onClose: () => void;
}

export default function DeviceModal({ device, onClose }: ModalProps) {
    if (!device) return null;

    return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">
            <motion.div
                initial={{ scale: 0.9, opacity: 0 }}
                animate={{ scale: 1, opacity: 1 }}
                exit={{ scale: 0.9, opacity: 0 }}
                className="w-full max-w-2xl bg-[#0a0a12] border border-[#00f0ff]/30 rounded-lg overflow-hidden shadow-[0_0_50px_rgba(0,240,255,0.1)]"
            >
                {/* Header */}
                <div className="flex items-center justify-between p-6 border-b border-white/10 bg-white/5">
                    <div className="flex items-center gap-3">
                        <Shield className="text-[#00f0ff] w-6 h-6" />
                        <div>
                            <h2 className="text-xl font-orbitron font-bold text-white tracking-wider">{device.hostname}</h2>
                            <p className="text-xs text-gray-400 font-mono">{device.mac.toUpperCase()}</p>
                        </div>
                    </div>
                    <button onClick={onClose} className="text-gray-400 hover:text-white transition-colors">
                        <X className="w-6 h-6" />
                    </button>
                </div>

                {/* Body */}
                <div className="p-6 grid grid-cols-2 gap-6">
                    {/* Visual Recog */}
                    <div className="col-span-2 md:col-span-1 bg-black/40 rounded-lg p-4 border border-white/5 flex flex-col items-center justify-center text-center">
                        <div className="w-24 h-24 rounded-full bg-[#00f0ff]/5 border border-[#00f0ff]/20 flex items-center justify-center mb-4 relative">
                            <Activity className="w-10 h-10 text-[#00f0ff] animate-pulse" />
                            <div className="absolute inset-0 border-t border-[#00f0ff] rounded-full animate-spin"></div>
                        </div>
                        <h3 className="text-sm font-semibold text-gray-300">{device.type}</h3>
                        <p className="text-xs text-gray-500 mt-1">{device.vendor}</p>
                        <div className="mt-4 flex gap-2">
                            <span className={cn(
                                "text-[10px] px-2 py-1 rounded border",
                                device.status === 'Online' ? "border-green-500/30 text-green-400 bg-green-500/10" : "border-red-500/30 text-red-400 bg-red-500/10"
                            )}>
                                {device.status.toUpperCase()}
                            </span>
                            <span className="text-[10px] px-2 py-1 rounded border border-[#00f0ff]/30 text-[#00f0ff] bg-[#00f0ff]/10">
                                PROTOCOL: TCP/IP
                            </span>
                        </div>
                    </div>

                    {/* Stats & Scan Data */}
                    <div className="col-span-2 md:col-span-1 space-y-4 font-mono text-sm">
                        <div className="space-y-2">
                            <label className="text-[10px] text-gray-500 uppercase tracking-widest">IP Configuration</label>
                            <div className="flex items-center justify-between p-2 bg-white/5 rounded border border-white/5">
                                <span className="text-gray-300">IPv4 Address</span>
                                <span className="text-[#00f0ff]">{device.ip}</span>
                            </div>
                            <div className="flex items-center justify-between p-2 bg-white/5 rounded border border-white/5">
                                <span className="text-gray-300">Subnet Mask</span>
                                <span className="text-gray-500">255.255.255.0</span>
                            </div>
                        </div>

                        <div className="space-y-2">
                            <label className="text-[10px] text-gray-500 uppercase tracking-widest">Open Ports (Simulated)</label>
                            <div className="grid grid-cols-3 gap-2">
                                {[80, 443, 22].map(port => (
                                    <div key={port} className="bg-black/40 border border-[#00f0ff]/20 p-2 text-center rounded text-xs text-[#00f0ff]">
                                        {port}
                                    </div>
                                ))}
                            </div>
                        </div>
                    </div>

                    {/* Terminal Output */}
                    <div className="col-span-2 bg-black border border-white/10 rounded font-mono text-xs p-3 h-32 overflow-y-auto">
                        <div className="flex items-center gap-2 text-gray-500 mb-2 border-b border-white/10 pb-1">
                            <Terminal className="w-3 h-3" />
                            <span>System Diagnostics</span>
                        </div>
                        <p className="text-green-500/80">{`> ping ${device.ip}`}</p>
                        <p className="text-gray-400">{`64 bytes from ${device.ip}: icmp_seq=1 ttl=64 time=0.045 ms`}</p>
                        <p className="text-gray-400">{`64 bytes from ${device.ip}: icmp_seq=2 ttl=64 time=0.038 ms`}</p>
                        <p className="text-gray-400">--- ping statistics ---</p>
                        <p className="text-gray-400">2 packets transmitted, 2 received, 0% packet loss</p>
                        <p className="text-yellow-500 mt-2">{`> vulscan --target ${device.ip}`}</p>
                        <p className="text-gray-400">Scanning services...</p>
                        <p className={device.risk_score > 7 ? 'text-red-500' : 'text-green-400'}>
                            {device.risk_score > 7 ? 'CRITICAL VULNERABILITY DETECTED: CVE-2023-XXXX' : 'No critical vulnerabilities found cleanly.'}
                        </p>
                    </div>
                </div>

                {/* Footer Actions */}
                <div className="p-4 bg-white/5 border-t border-white/10 flex justify-end gap-3">
                    <button onClick={onClose} className="px-4 py-2 text-xs font-bold text-gray-300 hover:bg-white/5 rounded transition-colors">
                        CLOSE
                    </button>
                    <button className="px-4 py-2 text-xs font-bold bg-[#00f0ff]/10 text-[#00f0ff] border border-[#00f0ff]/50 hover:bg-[#00f0ff]/20 rounded transition-colors flex items-center gap-2">
                        <Lock className="w-3 h-3" />
                        EXPLOIT (SIMULATED)
                    </button>
                </div>
            </motion.div>
        </div>
    );
}
