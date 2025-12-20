"use client";
import React, { useState, useEffect } from 'react';
import Sidebar from '@/components/Sidebar';
import { Shield, Plus, Ban, CheckCircle, Activity, Globe, Lock } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';

interface FirewallRule {
    id: string;
    type: 'INBOUND' | 'OUTBOUND';
    protocol: 'TCP' | 'UDP' | 'ICMP';
    port: string;
    action: 'ALLOW' | 'BLOCK';
    status: 'ACTIVE' | 'DISABLED';
    name: string;
}

const initialRules: FirewallRule[] = [
    { id: '1', type: 'INBOUND', protocol: 'TCP', port: '80', action: 'ALLOW', status: 'ACTIVE', name: 'HTTP Traffic' },
    { id: '2', type: 'INBOUND', protocol: 'TCP', port: '443', action: 'ALLOW', status: 'ACTIVE', name: 'HTTPS Traffic' },
    { id: '3', type: 'INBOUND', protocol: 'TCP', port: '22', action: 'BLOCK', status: 'ACTIVE', name: 'SSH Access' },
    { id: '4', type: 'OUTBOUND', protocol: 'UDP', port: '53', action: 'ALLOW', status: 'ACTIVE', name: 'DNS Queries' },
    { id: '5', type: 'INBOUND', protocol: 'ICMP', port: 'ALL', action: 'BLOCK', status: 'ACTIVE', name: 'Ping Requests' },
];

export default function FirewallPage() {
    const [rules, setRules] = useState<FirewallRule[]>([]);
    const [activeConnections, setActiveConnections] = useState(0);
    const [bytesBlocked, setBytesBlocked] = useState(0);

    // Hydration Safe Init
    useEffect(() => {
        setRules(initialRules);
        setActiveConnections(142);
    }, []);

    // Simulating Live Stats
    useEffect(() => {
        const interval = setInterval(() => {
            setActiveConnections(prev => prev + Math.floor(Math.random() * 5) - 2);
            setBytesBlocked(prev => prev + Math.floor(Math.random() * 1024));
        }, 2000);
        return () => clearInterval(interval);
    }, []);

    const toggleRuleStatus = (id: string) => {
        setRules(rules.map(rule =>
            rule.id === id ? { ...rule, status: rule.status === 'ACTIVE' ? 'DISABLED' : 'ACTIVE' } : rule
        ));
    };

    const [showModal, setShowModal] = useState(false);
    const [newRule, setNewRule] = useState<Partial<FirewallRule>>({
        type: 'INBOUND',
        protocol: 'TCP',
        port: '',
        action: 'BLOCK',
        status: 'ACTIVE',
        name: ''
    });

    const [editingId, setEditingId] = useState<string | null>(null);

    const handleSaveRule = () => {
        if (!newRule.name || !newRule.port) return;

        if (editingId) {
            setRules(rules.map(r => r.id === editingId ? { ...r, ...newRule } as FirewallRule : r));
        } else {
            const rule: FirewallRule = {
                id: Math.random().toString(),
                type: newRule.type as any,
                protocol: newRule.protocol as any,
                port: newRule.port,
                action: newRule.action as any,
                status: 'ACTIVE',
                name: newRule.name
            };
            setRules([...rules, rule]);
        }

        setShowModal(false);
        setEditingId(null);
        setNewRule({ type: 'INBOUND', protocol: 'TCP', port: '', action: 'BLOCK', status: 'ACTIVE', name: '' });
    };

    const openEditModal = (rule: FirewallRule) => {
        setNewRule(rule);
        setEditingId(rule.id);
        setShowModal(true);
    };

    return (
        <div className="flex min-h-screen bg-[#030014] text-white selection:bg-[#00f0ff]/30">
            <Sidebar />

            <main className="flex-1 p-8 lg:p-12 space-y-8 overflow-y-auto max-h-screen relative">
                <AnimatePresence>
                    {showModal && (
                        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm">
                            <motion.div
                                initial={{ opacity: 0, scale: 0.95 }}
                                animate={{ opacity: 1, scale: 1 }}
                                exit={{ opacity: 0, scale: 0.95 }}
                                className="w-full max-w-md bg-[#050510] border border-white/10 rounded-xl p-6 shadow-2xl"
                            >
                                <h2 className="text-xl font-bold font-orbitron mb-6 flex items-center gap-2">
                                    <Shield className="w-5 h-5 text-[#00f0ff]" />
                                    New Firewall Rule
                                </h2>

                                <div className="space-y-4">
                                    <div>
                                        <label className="block text-xs uppercase text-gray-500 mb-1">Rule Name</label>
                                        <input
                                            type="text"
                                            value={newRule.name}
                                            onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
                                            className="w-full bg-white/5 border border-white/10 rounded px-3 py-2 text-sm focus:border-[#00f0ff] outline-none"
                                            placeholder="e.g. Block FTP"
                                        />
                                    </div>

                                    <div className="grid grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-xs uppercase text-gray-500 mb-1">Port</label>
                                            <input
                                                type="text"
                                                value={newRule.port}
                                                onChange={(e) => setNewRule({ ...newRule, port: e.target.value })}
                                                className="w-full bg-white/5 border border-white/10 rounded px-3 py-2 text-sm focus:border-[#00f0ff] outline-none"
                                                placeholder="80, 443"
                                            />
                                        </div>
                                        <div>
                                            <label className="block text-xs uppercase text-gray-500 mb-1">Protocol</label>
                                            <select
                                                value={newRule.protocol}
                                                onChange={(e) => setNewRule({ ...newRule, protocol: e.target.value as any })}
                                                className="w-full bg-white/5 border border-white/10 rounded px-3 py-2 text-sm focus:border-[#00f0ff] outline-none"
                                            >
                                                <option value="TCP">TCP</option>
                                                <option value="UDP">UDP</option>
                                                <option value="ICMP">ICMP</option>
                                            </select>
                                        </div>
                                    </div>

                                    <div className="grid grid-cols-2 gap-4">
                                        <div>
                                            <label className="block text-xs uppercase text-gray-500 mb-1">Type</label>
                                            <select
                                                value={newRule.type}
                                                onChange={(e) => setNewRule({ ...newRule, type: e.target.value as any })}
                                                className="w-full bg-white/5 border border-white/10 rounded px-3 py-2 text-sm focus:border-[#00f0ff] outline-none"
                                            >
                                                <option value="INBOUND">INBOUND</option>
                                                <option value="OUTBOUND">OUTBOUND</option>
                                            </select>
                                        </div>
                                        <div>
                                            <label className="block text-xs uppercase text-gray-500 mb-1">Action</label>
                                            <select
                                                value={newRule.action}
                                                onChange={(e) => setNewRule({ ...newRule, action: e.target.value as any })}
                                                className="w-full bg-white/5 border border-white/10 rounded px-3 py-2 text-sm focus:border-[#00f0ff] outline-none"
                                            >
                                                <option value="ALLOW">ALLOW</option>
                                                <option value="BLOCK">BLOCK</option>
                                            </select>
                                        </div>
                                    </div>
                                </div>

                                <div className="flex justify-end gap-3 mt-8">
                                    <button
                                        onClick={() => setShowModal(false)}
                                        className="px-4 py-2 hover:bg-white/5 rounded text-gray-400 text-sm transition-colors"
                                    >
                                        Cancel
                                    </button>
                                    <button
                                        onClick={handleSaveRule}
                                        className="px-6 py-2 bg-[#00f0ff] text-black font-bold rounded text-sm hover:bg-[#00f0ff]/80 transition-colors"
                                    >
                                        {editingId ? 'Update Rule' : 'Create Rule'}
                                    </button>
                                </div>
                            </motion.div>
                        </div>
                    )}
                </AnimatePresence>

                {/* Header */}
                <div className="flex justify-between items-end">
                    <div>
                        <h1 className="text-4xl font-bold font-orbitron tracking-wide mb-2 flex items-center gap-3">
                            <Shield className="w-10 h-10 text-orange-500" />
                            Firewall Consoles
                        </h1>
                        <p className="text-gray-400">Manage packet filtering rules and traffic control.</p>
                    </div>
                    <button
                        onClick={() => {
                            setEditingId(null);
                            setNewRule({ type: 'INBOUND', protocol: 'TCP', port: '', action: 'BLOCK', status: 'ACTIVE', name: '' });
                            setShowModal(true);
                        }}
                        className="px-6 py-2 bg-[#00f0ff]/10 border border-[#00f0ff]/50 rounded text-[#00f0ff] font-bold hover:bg-[#00f0ff]/20 transition-all flex items-center gap-2"
                    >
                        <Plus className="w-4 h-4" /> Add Rule
                    </button>
                </div>

                {/* Firewall Stats */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                    <div className="glass-morphism p-6 rounded-xl border border-white/5 relative overflow-hidden">
                        <div className="absolute top-0 right-0 p-6 opacity-10">
                            <Activity className="w-16 h-16 text-orange-500" />
                        </div>
                        <p className="text-gray-400 text-xs uppercase tracking-widest font-semibold mb-2">Active Connections</p>
                        <p className="text-4xl font-bold font-mono text-white">{activeConnections}</p>
                        <div className="w-full h-1 mt-4 bg-white/5 rounded-full overflow-hidden">
                            <div className="h-full bg-orange-500 w-[70%] animate-pulse"></div>
                        </div>
                    </div>

                    <div className="glass-morphism p-6 rounded-xl border border-white/5 relative overflow-hidden">
                        <div className="absolute top-0 right-0 p-6 opacity-10">
                            <Ban className="w-16 h-16 text-red-500" />
                        </div>
                        <p className="text-gray-400 text-xs uppercase tracking-widest font-semibold mb-2">Threats Blocked</p>
                        <p className="text-4xl font-bold font-mono text-white">{(bytesBlocked / 1024).toFixed(2)} MB</p>
                        <div className="w-full h-1 mt-4 bg-white/5 rounded-full overflow-hidden">
                            <div className="h-full bg-red-500 w-[45%]"></div>
                        </div>
                    </div>

                    <div className="glass-morphism p-6 rounded-xl border border-white/5 relative overflow-hidden">
                        <div className="absolute top-0 right-0 p-6 opacity-10">
                            <CheckCircle className="w-16 h-16 text-emerald-500" />
                        </div>
                        <p className="text-gray-400 text-xs uppercase tracking-widest font-semibold mb-2">System Status</p>
                        <p className="text-4xl font-bold font-mono text-emerald-400">OPTIMAL</p>
                        <div className="w-full h-1 mt-4 bg-white/5 rounded-full overflow-hidden">
                            <div className="h-full bg-emerald-500 w-[95%]"></div>
                        </div>
                    </div>
                </div>

                {/* Rules Table */}
                <div className="glass-morphism rounded-xl border border-white/5 overflow-hidden">
                    <div className="p-6 border-b border-white/5 flex items-center justify-between">
                        <h2 className="text-lg font-semibold text-gray-200">Active Ruleset</h2>
                        <div className="flex gap-2 text-xs font-mono text-gray-500">
                            <span>INBOUND: {rules.filter(r => r.type === 'INBOUND').length}</span>
                            <span>|</span>
                            <span>OUTBOUND: {rules.filter(r => r.type === 'OUTBOUND').length}</span>
                        </div>
                    </div>

                    <div className="overflow-x-auto">
                        <table className="w-full text-left">
                            <thead className="bg-white/5 text-xs uppercase text-gray-400">
                                <tr>
                                    <th className="px-6 py-4 font-semibold tracking-wider">Status</th>
                                    <th className="px-6 py-4 font-semibold tracking-wider">Rule Name</th>
                                    <th className="px-6 py-4 font-semibold tracking-wider">Type</th>
                                    <th className="px-6 py-4 font-semibold tracking-wider">Protocol</th>
                                    <th className="px-6 py-4 font-semibold tracking-wider">Port</th>
                                    <th className="px-6 py-4 font-semibold tracking-wider">Action</th>
                                    <th className="px-6 py-4 font-semibold tracking-wider text-right">Controls</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-white/5 text-sm">
                                <AnimatePresence>
                                    {rules.map((rule) => (
                                        <motion.tr
                                            key={rule.id}
                                            initial={{ opacity: 0 }}
                                            animate={{ opacity: 1 }}
                                            exit={{ opacity: 0 }}
                                            className="hover:bg-white/5 transition-colors group"
                                        >
                                            <td className="px-6 py-4">
                                                <div className={`w-2 h-2 rounded-full ${rule.status === 'ACTIVE' ? 'bg-emerald-500 shadow-[0_0_8px_#10b981]' : 'bg-gray-600'}`}></div>
                                            </td>
                                            <td className="px-6 py-4 font-medium text-white">{rule.name}</td>
                                            <td className="px-6 py-4">
                                                <span className={`px-2 py-1 rounded text-[10px] font-bold ${rule.type === 'INBOUND' ? 'bg-blue-500/10 text-blue-400 border border-blue-500/20' : 'bg-purple-500/10 text-purple-400 border border-purple-500/20'}`}>
                                                    {rule.type}
                                                </span>
                                            </td>
                                            <td className="px-6 py-4 font-mono text-gray-400">{rule.protocol}</td>
                                            <td className="px-6 py-4 font-mono text-[#00f0ff]">{rule.port}</td>
                                            <td className="px-6 py-4">
                                                <span className={`flex items-center gap-1 font-bold ${rule.action === 'ALLOW' ? 'text-emerald-400' : 'text-red-400'}`}>
                                                    {rule.action === 'ALLOW' ? <CheckCircle className="w-3 h-3" /> : <Ban className="w-3 h-3" />}
                                                    {rule.action}
                                                </span>
                                            </td>
                                            <td className="px-6 py-4 text-right">
                                                <div className="flex justify-end gap-3">
                                                    <button
                                                        onClick={() => openEditModal(rule)}
                                                        className="text-blue-500 hover:text-blue-400 transition-colors"
                                                    >
                                                        Edit
                                                    </button>
                                                    <button
                                                        onClick={() => toggleRuleStatus(rule.id)}
                                                        className="text-gray-500 hover:text-white transition-colors"
                                                    >
                                                        {rule.status === 'ACTIVE' ? 'Disable' : 'Enable'}
                                                    </button>
                                                    <button
                                                        onClick={() => setRules(rules.filter(r => r.id !== rule.id))}
                                                        className="text-red-500/50 hover:text-red-500 transition-colors"
                                                    >
                                                        Delete
                                                    </button>
                                                </div>
                                            </td>
                                        </motion.tr>
                                    ))}
                                </AnimatePresence>
                            </tbody>
                        </table>
                    </div>
                </div>

            </main>
        </div>
    );
}
