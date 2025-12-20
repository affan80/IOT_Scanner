import React from 'react';
import { Shield, ShieldAlert, Wifi, Activity } from 'lucide-react';

interface StatsCardProps {
    title: string;
    value: number | string;
    variant?: 'default' | 'danger' | 'success';
    icon: 'shield' | 'alert' | 'wifi' | 'activity';
}

export default function StatsCard({ title, value, variant = 'default', icon }: StatsCardProps) {
    const getStyles = () => {
        if (variant === 'danger') return {
            border: 'border-[#ff003c]/30',
            text: 'text-[#ff003c]',
            glow: 'shadow-[0_0_20px_rgba(255,0,60,0.1)]'
        };
        if (variant === 'success') return {
            border: 'border-[#0aff60]/30',
            text: 'text-[#0aff60]',
            glow: 'shadow-[0_0_20px_rgba(10,255,96,0.1)]'
        };
        return {
            border: 'border-[#00f3ff]/30',
            text: 'text-[#00f3ff]',
            glow: 'shadow-[0_0_20px_rgba(0,243,255,0.1)]'
        };
    };

    const styles = getStyles();

    const Icon = () => {
        if (icon === 'shield') return <Shield className="w-5 h-5 opacity-70" />;
        if (icon === 'alert') return <ShieldAlert className="w-5 h-5 opacity-70" />;
        if (icon === 'wifi') return <Wifi className="w-5 h-5 opacity-70" />;
        return <Activity className="w-5 h-5 opacity-70" />;
    };

    return (
        <div className={`glass-card p-6 rounded-none border-l-4 ${styles.border} ${styles.glow} relative overflow-hidden group transition-all duration-300 hover:bg-white/5`}>
            <div className="absolute top-0 right-0 p-3 opacity-20 group-hover:opacity-40 transition-opacity">
                <Icon />
            </div>
            <h3 className="text-gray-400 text-xs uppercase tracking-[0.2em] font-orbitron mb-1">{title}</h3>
            <span className={`text-4xl font-bold font-mono ${styles.text} drop-shadow-md`}>
                {value}
            </span>
        </div>
    );
}
