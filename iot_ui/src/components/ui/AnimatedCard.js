"use client"
import { motion } from 'framer-motion'

export default function AnimatedCard({ children, className = "", delay = 0 }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5, delay }}
      className={`bg-white/10 backdrop-blur-md border border-white/20 rounded-2xl shadow-2xl ${className}`}
    >
      {children}
    </motion.div>
  )
}
