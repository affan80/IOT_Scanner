"use client";
import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { Laptop, Smartphone, Video, Wifi, Cpu, Disc, ChevronRight } from 'lucide-react';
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

interface DeviceTableProps {
    devices: Device[];
    onSelectDevice: (device: Device) => void;
}

const getDeviceIcon = (type: string) => {
    const t = type.toLowerCase();
    if (t.includes('camera')) return <Video className="w-4 h-4 text-purple-400" />;
    if (t.includes('phone')) return <Smartphone className="w-4 h-4 text-blue-400" />;
    if (t.includes('laptop') || t.includes('workstation')) return <Laptop className="w-4 h-4 text-cyan-400" />;
    if (t.includes('router') || t.includes('wifi')) return <Wifi className="w-4 h-4 text-yellow-400" />;
    if (t.includes('thermostat') || t.includes('sensor')) return <Cpu className="w-4 h-4 text-green-400" />;
    return <Disc className="w-4 h-4 text-gray-400" />;
};

export default function DeviceTable({ devices, onSelectDevice }: DeviceTableProps) {
    return (
        <div className="glass-morphism rounded-xl overflow-hidden border border-white/5 relative">
            <div className="absolute top-0 inset-x-0 h-[1px] bg-gradient-to-r from-transparent via-[#00f0ff]/50 to-transparent"></div>

            <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                    <thead className="bg-[#0a0a12] border-b border-white/5 text-[10px] text-gray-400 font-orbitron uppercase tracking-widest">
                        <tr>
                            <th className="px-6 py-4 font-normal">Details</th>
                            <th className="px-6 py-4 font-normal">Status</th>
                            <th className="px-6 py-4 font-normal">Identity</th>
                            <th className="px-6 py-4 font-normal text-right">Risk Assessment</th>
                            <th className="px-6 py-4 font-normal w-10"></th>
                        </tr>
                    </thead>
                    <tbody className="divide-y divide-white/5 font-mono text-xs">
                        {devices.map((device, idx) => (
                            <motion.tr
                                initial={{ opacity: 0, x: -20 }}
                                animate={{ opacity: 1, x: 0 }}
                                transition={{ delay: idx * 0.05 }}
                                key={`${device.mac}-${idx}`}
                                onClick={() => onSelectDevice(device)}
                                className="group hover:bg-white/5 transition-colors cursor-pointer"
                            >
                                <td className="px-6 py-4">
                                    <div className="flex items-center gap-4">
                                        <div className="p-2 rounded bg-white/5 group-hover:bg-[#00f0ff]/10 group-hover:text-[#00f0ff] transition-colors">
                                            {getDeviceIcon(device.type)}
                                        </div>
                                        <div>
                                            <span className="block text-white font-medium text-sm font-sans mb-0.5">{device.hostname}</span>
                                            <span className="block text-gray-500 text-[10px] uppercase">{device.vendor}</span>
                                        </div>
                                    </div>
                                </td>
                                <td className="px-6 py-4">
                                    <span className={cn(
                                        "inline-flex items-center gap-2 px-2.5 py-1 rounded-full text-[10px] font-medium border transition-all",
                                        device.status === 'Online' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                                            device.status === 'Vulnerable' ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                                                'bg-gray-800 text-gray-400 border-gray-700'
                                    )}>
                                        <div className={cn(
                                            "w-1.5 h-1.5 rounded-full",
                                            device.status === 'Online' ? 'bg-emerald-400 animate-pulse' :
                                                device.status === 'Vulnerable' ? 'bg-red-500 animate-ping' :
                                                    'bg-gray-500'
                                        )}></div>
                                        {device.status}
                                    </span>
                                </td>
                                <td className="px-6 py-4">
                                    <div className="flex flex-col gap-1">
                                        <span className="text-[#00f0ff]">{device.ip}</span>
                                        <div className="flex items-center gap-3">
                                            <span className="text-gray-500 text-[10px]">{device.mac}</span>
                                            {(device as any).rssi && (
                                                <span className="text-emerald-500/70 text-[9px] font-bold">
                                                    RSSI: {(device as any).rssi} | CH: {(device as any).channel}
                                                </span>
                                            )}
                                        </div>
                                    </div>
                                </td>
                                <td className="px-6 py-4 text-right">
                                    <div className="flex flex-col items-end gap-1">
                                        <span className={cn(
                                            "text-lg font-bold font-orbitron",
                                            device.risk_score > 7 ? 'text-red-500 text-glow' :
                                                device.risk_score > 4 ? 'text-yellow-400' : 'text-emerald-400'
                                        )}>
                                            {device.risk_score}/10
                                        </span>
                                        <div className="w-24 h-1 bg-gray-800 rounded-full overflow-hidden">
                                            <div
                                                className={cn("h-full",
                                                    device.risk_score > 7 ? 'bg-red-500' :
                                                        device.risk_score > 4 ? 'bg-yellow-400' : 'bg-emerald-400'
                                                )}
                                                style={{ width: `${device.risk_score * 10}%` }}
                                            ></div>
                                        </div>
                                    </div>
                                </td>
                                <td className="px-6 py-4">
                                    <ChevronRight className="w-4 h-4 text-gray-600 group-hover:text-[#00f0ff] group-hover:translate-x-1 transition-all" />
                                </td>
                            </motion.tr>
                        ))}
                        {devices.length === 0 && (
                            <tr>
                                <td colSpan={5} className="px-6 py-24 text-center">
                                    <span className="text-gray-600 font-mono text-xs">NO SIGNALS DETECTED IN RANGE</span>
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>
        </div>
    );
}
