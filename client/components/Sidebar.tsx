"use client";
import React from 'react';
import { motion } from 'framer-motion';
import { LayoutDashboard, Radio, Shield, Settings, Terminal, LogOut } from 'lucide-react';

const navItems = [
    { icon: LayoutDashboard, label: 'Dashboard', active: true },
    { icon: Radio, label: 'Radar Map', active: false },
    { icon: Shield, label: 'Security', active: false },
    { icon: Terminal, label: 'Logs', active: false },
];

export default function Sidebar() {
    return (
        <aside className="hidden lg:flex flex-col w-64 h-screen border-r border-white/5 bg-[#050510]/80 backdrop-blur-xl sticky top-0">
            {/* Logo */}
            <div className="p-8">
                <div className="flex items-center gap-2">
                    <div className="w-2 h-8 bg-[#00f0ff] rounded-sm shadow-[0_0_10px_#00f0ff]"></div>
                    <span className="font-orbitron font-bold text-xl tracking-wider text-white">
                        DEFENSE<span className="text-[#00f0ff]">GRID</span>
                    </span>
                </div>
                <div className="mt-2 text-[10px] ml-4 text-gray-500 font-mono">
                    V.3.1.0-ALPHA
                </div>
            </div>

            {/* Nav */}
            <nav className="flex-1 px-4 space-y-1">
                {navItems.map((item) => (
                    <button
                        key={item.label}
                        className={`w-full flex items-center gap-3 px-4 py-3 rounded-lg text-sm font-medium transition-all ${item.active
                                ? 'bg-[#00f0ff]/10 text-[#00f0ff] border border-[#00f0ff]/20'
                                : 'text-gray-400 hover:text-white hover:bg-white/5'
                            }`}
                    >
                        <item.icon className="w-4 h-4" />
                        {item.label}
                        {item.active && (
                            <motion.div
                                layoutId="sidebar-active"
                                className="ml-auto w-1 h-1 bg-[#00f0ff] rounded-full shadow-[0_0_5px_#00f0ff]"
                            />
                        )}
                    </button>
                ))}
            </nav>

            {/* User */}
            <div className="p-4 border-t border-white/5">
                <button className="w-full flex items-center gap-3 px-4 py-3 text-gray-400 hover:text-white text-sm transition-colors rounded-lg hover:bg-white/5">
                    <LogOut className="w-4 h-4" />
                    Disconnect Session
                </button>
            </div>
        </aside>
    );
}
