// Device type to image mapping
export const deviceImages = {
  'router': '/images/devices/router.png',
  'phone': '/images/devices/smartphone.png',
  'laptop': '/images/devices/laptop.png',
  'desktop': '/images/devices/desktop.png',
  'server': '/images/devices/server.png',
  'camera': '/images/devices/camera.png',
  'tv': '/images/devices/smart-tv.png',
  'thermostat': '/images/devices/thermostat.png',
  'speaker': '/images/devices/speaker.png',
  'watch': '/images/devices/smartwatch.png',
  'tablet': '/images/devices/tablet.png',
  'printer': '/images/devices/printer.png',
  'nas': '/images/devices/nas.png',
  'switch': '/images/devices/switch.png',
  'access_point': '/images/devices/access-point.png',
  'iot_device': '/images/devices/iot-generic.png',
  'unknown': '/images/devices/unknown.png'
}

// Device type to friendly name mapping
export const deviceFriendlyNames = {
  'router': 'Network Router',
  'phone': 'Smartphone',
  'laptop': 'Laptop Computer',
  'desktop': 'Desktop Computer',
  'server': 'Network Server',
  'camera': 'Security Camera',
  'tv': 'Smart TV',
  'thermostat': 'Smart Thermostat',
  'speaker': 'Smart Speaker',
  'watch': 'Smart Watch',
  'tablet': 'Tablet',
  'printer': 'Network Printer',
  'nas': 'Network Storage',
  'switch': 'Network Switch',
  'access_point': 'WiFi Access Point',
  'iot_device': 'IoT Device',
  'unknown': 'Unknown Device'
}

// Fallback images for when specific images aren't available
export const getDeviceImage = (deviceType) => {
  const normalizedType = deviceType?.toLowerCase() || 'unknown'
  return deviceImages[normalizedType] || deviceImages.unknown
}

export const getDeviceFriendlyName = (deviceType) => {
  const normalizedType = deviceType?.toLowerCase() || 'unknown'
  return deviceFriendlyNames[normalizedType] || deviceFriendlyNames.unknown
}
