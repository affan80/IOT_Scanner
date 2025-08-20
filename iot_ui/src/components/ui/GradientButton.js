"use client"
import { motion } from 'framer-motion'

export default function GradientButton({ 
  children, 
  onClick, 
  disabled = false, 
  className = "",
  variant = "primary"
}) {
  const baseClasses = "px-6 py-3 rounded-xl font-semibold text-white transition-all duration-300 transform hover:scale-105 disabled:scale-100"
  
  const variants = {
    primary: "bg-gradient-to-r from-blue-500 via-purple-500 to-pink-500 hover:from-blue-600 hover:via-purple-600 hover:to-pink-600 shadow-lg hover:shadow-xl",
    secondary: "bg-gradient-to-r from-green-400 via-teal-500 to-cyan-500 hover:from-green-500 hover:via-teal-600 hover:to-cyan-600 shadow-lg hover:shadow-xl",
    danger: "bg-gradient-to-r from-red-500 via-orange-500 to-yellow-500 hover:from-red-600 hover:via-orange-600 hover:to-yellow-600 shadow-lg hover:shadow-xl"
  }

  return (
    <motion.button
      whileHover={{ scale: disabled ? 1 : 1.05 }}
      whileTap={{ scale: disabled ? 1 : 0.95 }}
      onClick={onClick}
      disabled={disabled}
      className={`${baseClasses} ${variants[variant]} ${className} disabled:opacity-50 disabled:cursor-not-allowed`}
    >
      {children}
    </motion.button>
  )
}
