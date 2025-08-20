"use client"
import { motion } from 'framer-motion'

export default function LoadingSpinner({ size = "medium" }) {
  const sizes = {
    small: "w-6 h-6",
    medium: "w-12 h-12",
    large: "w-16 h-16"
  }

  return (
    <div className="flex items-center justify-center">
      <motion.div
        animate={{ rotate: 360 }}
        transition={{ duration: 1, repeat: Infinity, ease: "linear" }}
        className={`${sizes[size]} relative`}
      >
        <div className="absolute inset-0 rounded-full border-4 border-gray-200">
          <div className="absolute inset-0 rounded-full border-4 border-transparent border-t-blue-500 animate-spin" />
        </div>
        <div className="absolute inset-2 rounded-full border-4 border-transparent border-r-purple-500 animate-spin" style={{ animationDelay: '0.1s' }} />
        <div className="absolute inset-4 rounded-full border-4 border-transparent border-b-pink-500 animate-spin" style={{ animationDelay: '0.2s' }} />
      </motion.div>
    </div>
  )
}
