"use client";
import React, { useState, useEffect } from 'react';
import Sidebar from '@/components/Sidebar';
import { Terminal, FileText, Search, Download, Trash2, Filter, AlertCircle, CheckCircle, Info } from 'lucide-react';

interface LogEntry {
    id: string;
    timestamp: string;
    level: 'INFO' | 'WARN' | 'ERROR' | 'SUCCESS';
    source: string;
    message: string;
}

// Mock Data Generation
const generateLogs = (): LogEntry[] => {
    const logs: LogEntry[] = [];
    const levels = ['INFO', 'WARN', 'ERROR', 'SUCCESS'];
    const sources = ['NetworkScanner', 'AuthModule', 'Firewall', 'SystemKernel', 'Database'];
    const messages = [
        'Connection attempt from 192.168.1.105 blocked.',
        'Database backup completed successfully.',
        'Latency spike detected on interface eth0.',
        'User admin logged in from localhost.',
        'Failed to resolve DNS entry for update server.',
        'Packet inspection complete. 0 threats found.',
        'New device discovered: ESP_32_DEVICE (MAC: AA:BB:CC)',
        'Encryption keys rotated.',
        'API rate limit warning (80% capacity).'
    ];

    for (let i = 0; i < 50; i++) {
        const level = levels[Math.floor(Math.random() * levels.length)] as any;
        logs.push({
            id: `LOG-${1000 + i}`,
            timestamp: new Date(Date.now() - i * 60000 * Math.random() * 10).toISOString(),
            level: level,
            source: sources[Math.floor(Math.random() * sources.length)],
            message: messages[Math.floor(Math.random() * messages.length)]
        });
    }
    return logs.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
};

export default function LogsPage() {
    const [searchTerm, setSearchTerm] = useState('');
    const [logs, setLogs] = useState<LogEntry[]>([]);
    const [filterLevel, setFilterLevel] = useState<string>('ALL');
    const [isClient, setIsClient] = useState(false);
    const [showFilter, setShowFilter] = useState(false);

    useEffect(() => {
        setLogs(generateLogs());
        setIsClient(true);
    }, []);

    const filteredLogs = logs.filter(log => {
        const matchesSearch = log.message.toLowerCase().includes(searchTerm.toLowerCase()) ||
            log.source.toLowerCase().includes(searchTerm.toLowerCase());
        const matchesFilter = filterLevel === 'ALL' || log.level === filterLevel;
        return matchesSearch && matchesFilter;
    });

    const handleExportCSV = () => {
        const headers = ['ID', 'Timestamp', 'Level', 'Source', 'Message'];
        const csvContent = [
            headers.join(','),
            ...logs.map(log =>
                [log.id, log.timestamp, log.level, log.source, `"${log.message.replace(/"/g, '""')}"`].join(',')
            )
        ].join('\n');

        const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
        const link = document.createElement('a');
        if (link.download !== undefined) {
            const url = URL.createObjectURL(blob);
            link.setAttribute('href', url);
            link.setAttribute('download', 'system_logs.csv');
            link.style.visibility = 'hidden';
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
        }
    };

    if (!isClient) return null;

    return (
        <div className="flex min-h-screen bg-[#030014] text-white selection:bg-[#00f0ff]/30">
            <Sidebar />

            <main className="flex-1 p-8 lg:p-12 space-y-8 overflow-y-auto max-h-screen h-screen flex flex-col">
                {/* Header */}
                <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
                    <div>
                        <h1 className="text-3xl font-bold font-orbitron tracking-wide mb-1 flex items-center gap-3">
                            <Terminal className="w-8 h-8 text-[#00f0ff]" />
                            System Logs
                        </h1>
                        <p className="text-gray-400 text-sm">Audit trails and system debug information.</p>
                    </div>

                    <div className="flex gap-2">
                        <button
                            onClick={handleExportCSV}
                            className="flex items-center gap-2 px-4 py-2 bg-white/5 hover:bg-white/10 border border-white/10 rounded-lg text-sm transition-colors"
                        >
                            <Download className="w-4 h-4" /> Export CSV
                        </button>
                        <button
                            onClick={() => setLogs([])}
                            className="flex items-center gap-2 px-4 py-2 bg-red-500/10 hover:bg-red-500/20 border border-red-500/30 text-red-500 rounded-lg text-sm transition-colors"
                        >
                            <Trash2 className="w-4 h-4" /> Clear Logs
                        </button>
                    </div>
                </div>

                {/* Toolbar */}
                <div className="glass-morphism p-4 rounded-xl border border-white/5 flex flex-col md:flex-row gap-4 items-center justify-between">
                    <div className="relative w-full md:w-96">
                        <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500" />
                        <input
                            type="text"
                            placeholder="Search logs by keyword or source..."
                            value={searchTerm}
                            onChange={(e) => setSearchTerm(e.target.value)}
                            className="w-full bg-black/40 border border-white/10 rounded-lg pl-10 pr-4 py-2 text-sm text-white focus:border-[#00f0ff] focus:outline-none transition-colors"
                        />
                    </div>

                    <div className="relative">
                        <button
                            onClick={() => setShowFilter(!showFilter)}
                            className="flex items-center gap-2 text-gray-400 hover:text-white transition-colors"
                        >
                            <Filter className="w-4 h-4" />
                            <span className="text-sm">Filter: {filterLevel}</span>
                        </button>

                        {showFilter && (
                            <div className="absolute right-0 top-full mt-2 w-32 bg-[#050510] border border-white/10 rounded-lg shadow-xl p-1 z-20">
                                {['ALL', 'INFO', 'WARN', 'ERROR', 'SUCCESS'].map(level => (
                                    <button
                                        key={level}
                                        onClick={() => {
                                            setFilterLevel(level);
                                            setShowFilter(false);
                                        }}
                                        className={`w-full text-left px-3 py-2 text-xs font-mono rounded hover:bg-white/5 transition-colors ${filterLevel === level ? 'text-[#00f0ff]' : 'text-gray-400'
                                            }`}
                                    >
                                        {level}
                                    </button>
                                ))}
                            </div>
                        )}
                    </div>
                </div>

                {/* Logs Terminal */}
                <div className="flex-1 glass-morphism rounded-xl border border-white/5 overflow-hidden flex flex-col">
                    <div className="bg-black/40 border-b border-white/5 px-6 py-3 flex items-center justify-between text-xs font-mono text-gray-500">
                        <div className="flex gap-2">
                            <div className="w-3 h-3 rounded-full bg-red-500/50"></div>
                            <div className="w-3 h-3 rounded-full bg-yellow-500/50"></div>
                            <div className="w-3 h-3 rounded-full bg-green-500/50"></div>
                        </div>
                        <span>console.output // reading stream...</span>
                    </div>

                    <div className="flex-1 overflow-auto p-4 font-mono text-xs space-y-0.5 custom-scrollbar">
                        {filteredLogs.map((log) => (
                            <div key={log.id} className="group hover:bg-white/5 px-2 py-1.5 rounded flex gap-4 transition-colors">
                                <span className="text-gray-600 w-36 shrink-0 select-none">{log.timestamp.replace('T', ' ').split('.')[0]}</span>
                                <span className={`w-16 shrink-0 font-bold ${log.level === 'ERROR' ? 'text-red-500' :
                                    log.level === 'WARN' ? 'text-yellow-500' :
                                        log.level === 'SUCCESS' ? 'text-emerald-500' :
                                            'text-blue-400'
                                    }`}>
                                    {log.level}
                                </span>
                                <span className="text-[#00f0ff] w-32 shrink-0 hidden md:block opacity-70">[{log.source}]</span>
                                <span className="text-gray-300 group-hover:text-white transition-colors">{log.message}</span>
                            </div>
                        ))}
                        {filteredLogs.length === 0 && (
                            <div className="h-full flex flex-col items-center justify-center text-gray-600">
                                <FileText className="w-12 h-12 mb-4 opacity-20" />
                                <p>No logs found matching criteria.</p>
                            </div>
                        )}
                    </div>
                </div>

            </main>
        </div>
    );
}
