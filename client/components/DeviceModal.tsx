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
    // Hooks must run unconditionally (rules-of-hooks): the early return
    // previously sat ABOVE these useState calls, breaking hook order when
    // a device was selected after the modal had rendered empty.
    const [exploitLog, setExploitLog] = React.useState<string[]>([]);
    const [isExploiting, setIsExploiting] = React.useState(false);

    if (!device) return null;

    const runExploitSim = () => {
        setIsExploiting(true);
        setExploitLog([]);
        const steps = [
            `> initializing bypass sequence for ${device.ip}...`,
            `> injecting payload via port 443...`,
            `> bypassing perimeter firewall...`,
            `> escalating privileges to UID 0...`,
            `> [SUCCESS] Shell access obtained.`,
            `> extracting sensitive metadata...`,
            `> simulation complete. payload destroyed.`
        ];

        steps.forEach((step, i) => {
            setTimeout(() => {
                setExploitLog(prev => [...prev, step]);
                if (i === steps.length - 1) setIsExploiting(false);
            }, (i + 1) * 800);
        });
    };

    return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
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
                            <h2 className="text-xl font-orbitron font-bold text-white tracking-wider">{device.hostname || 'Unknown Node'}</h2>
                            <p className="text-xs text-gray-400 font-mono">{device.mac?.toUpperCase() || 'NO-MAC-ADDR'}</p>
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
                            <Activity className={cn("w-10 h-10 text-[#00f0ff]", isExploiting && "animate-spin")} />
                            <div className={cn("absolute inset-0 border-t border-[#00f0ff] rounded-full", isExploiting ? "animate-spin" : "animate-pulse")}></div>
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
                                RISK: {device.risk_score}/10
                            </span>
                        </div>
                    </div>

                    {/* Stats & Scan Data */}
                    <div className="col-span-2 md:col-span-1 space-y-4 font-mono text-sm">
                        <div className="space-y-2">
                            <label className="text-[10px] text-gray-500 uppercase tracking-widest">Target Intel</label>
                            <div className="flex items-center justify-between p-2 bg-white/5 rounded border border-white/5">
                                <span className="text-gray-300">IPv4 Address</span>
                                <span className="text-[#00f0ff] font-bold">{device.ip}</span>
                            </div>
                            <div className="flex items-center justify-between p-2 bg-white/5 rounded border border-white/5">
                                <span className="text-gray-300">Identity</span>
                                <span className="text-gray-400 text-xs truncate max-w-[120px]">{device.hostname}</span>
                            </div>
                        </div>

                        <div className="space-y-2">
                            <label className="text-[10px] text-gray-500 uppercase tracking-widest">Vulnerable Entry Points</label>
                            <div className="grid grid-cols-3 gap-2">
                                {[80, 443, 22, 1883, 8080].map(port => (
                                    <div key={port} className="bg-black/40 border border-[#00f0ff]/20 p-2 text-center rounded text-xs text-[#00f0ff] hover:bg-[#00f0ff]/10 transition-colors cursor-crosshair">
                                        {port}
                                    </div>
                                ))}
                            </div>
                        </div>
                    </div>

                    {/* Terminal Output */}
                    <div className="col-span-2 bg-black border border-white/10 rounded font-mono text-xs p-3 h-40 overflow-y-auto custom-scrollbar">
                        <div className="flex items-center gap-2 text-[#00f0ff] mb-2 border-b border-white/10 pb-1">
                            <Terminal className="w-3 h-3" />
                            <span>Simulation Terminal</span>
                        </div>
                        {!isExploiting && exploitLog.length === 0 ? (
                            <>
                                <p className="text-green-500/80">{`> ping ${device.ip}`}</p>
                                <p className="text-gray-400">{`64 bytes from ${device.ip}: icmp_seq=1 ttl=64 time=0.045 ms`}</p>
                                <p className="text-gray-400">{`64 bytes from ${device.ip}: icmp_seq=2 ttl=64 time=0.038 ms`}</p>
                                <p className="text-gray-400">--- ping statistics ---</p>
                                <p className="text-gray-400">2 packets transmitted, 2 received, 0% packet loss</p>
                                <p className="text-yellow-500 mt-2">{`> vulscan --target ${device.ip}`}</p>
                                <p className="text-gray-400">Scanning for entry vectors...</p>
                                <p className={device.risk_score > 6 ? 'text-red-500' : 'text-green-400'}>
                                    {device.risk_score > 6 ? 'CRITICAL EXPLOIT VECTOR IDENTIFIED' : 'No obvious vulnerabilities found (Deep scan required).'}
                                </p>
                            </>
                        ) : (
                            <div className="space-y-1">
                                {exploitLog.map((log, i) => (
                                    <p key={i} className={cn(
                                        "transition-all duration-300",
                                        log.includes('SUCCESS') ? 'text-green-400 font-bold' :
                                            log.includes('complete') ? 'text-[#00f0ff]' : 'text-gray-400'
                                    )}>
                                        {log}
                                    </p>
                                ))}
                                {isExploiting && <p className="text-white animate-pulse">_</p>}
                            </div>
                        )}
                    </div>
                </div>

                {/* Footer Actions */}
                <div className="p-4 bg-white/5 border-t border-white/10 flex justify-end gap-3">
                    <button
                        onClick={onClose}
                        disabled={isExploiting}
                        className="px-4 py-2 text-xs font-bold text-gray-300 hover:bg-white/5 rounded transition-colors disabled:opacity-30"
                    >
                        CLOSE
                    </button>
                    <button
                        onClick={runExploitSim}
                        disabled={isExploiting}
                        className={cn(
                            "px-4 py-2 text-xs font-bold rounded transition-all flex items-center gap-2",
                            isExploiting
                                ? "bg-red-500/20 text-red-500 border border-red-500/50"
                                : "bg-[#00f0ff]/10 text-[#00f0ff] border border-[#00f0ff]/50 hover:bg-[#00f0ff]/20 hover:scale-105 active:scale-95 shadow-[0_0_15px_rgba(0,240,255,0.1)]"
                        )}
                    >
                        <Lock className={cn("w-3 h-3", isExploiting && "animate-bounce")} />
                        {isExploiting ? 'SIMULATING...' : 'EXPLOIT (SIMULATED)'}
                    </button>
                </div>
            </motion.div>
        </div>
    );
}

