export interface DataPoint {
  x: number
  y: number
  value?: number
}

export function lttbDownsample(data: DataPoint[], threshold: number): DataPoint[] {
  if (threshold >= data.length || threshold === 0) {
    return data
  }

  const sampled: DataPoint[] = []
  const bucketSize = (data.length - 2) / (threshold - 2)

  sampled.push(data[0])

  for (let i = 0; i < threshold - 2; i++) {
    const avgRangeStart = Math.floor((i + 1) * bucketSize) + 1
    const avgRangeEnd = Math.floor((i + 2) * bucketSize) + 1
    const avgRangeEndClamped = Math.min(avgRangeEnd, data.length)

    let avgX = 0
    let avgY = 0
    let avgValue = 0
    const avgRangeLength = avgRangeEndClamped - avgRangeStart

    for (let j = avgRangeStart; j < avgRangeEndClamped; j++) {
      avgX += data[j].x
      avgY += data[j].y
      avgValue += data[j].value || 0
    }

    avgX /= avgRangeLength
    avgY /= avgRangeLength
    avgValue /= avgRangeLength

    const rangeOffs = Math.floor(i * bucketSize) + 1
    const rangeTo = Math.floor((i + 1) * bucketSize) + 1

    const pointA = sampled[sampled.length - 1]
    const pointC: DataPoint = { x: avgX, y: avgY, value: avgValue }

    let maxArea = -1
    let nextPointIndex = rangeOffs

    for (let j = rangeOffs; j < rangeTo; j++) {
      const area = triangleArea(pointA, data[j], pointC)
      if (area > maxArea) {
        maxArea = area
        nextPointIndex = j
      }
    }

    sampled.push(data[nextPointIndex])
  }

  sampled.push(data[data.length - 1])
  return sampled
}

function triangleArea(p1: DataPoint, p2: DataPoint, p3: DataPoint): number {
  return (
    Math.abs(
      (p1.x * (p2.y - p3.y) + p2.x * (p3.y - p1.y) + p3.x * (p1.y - p2.y)) / 2
    )
  )
}

export function throttle<T extends (...args: any[]) => any>(
  func: T,
  limit: number
): (...args: Parameters<T>) => void {
  let inThrottle = false
  let lastResult: ReturnType<T> | null = null

  return function (this: any, ...args: Parameters<T>) {
    if (!inThrottle) {
      inThrottle = true
      lastResult = func.apply(this, args)
      setTimeout(() => {
        inThrottle = false
      }, limit)
    }
  }
}

export function debounce<T extends (...args: any[]) => any>(
  func: T,
  wait: number
): (...args: Parameters<T>) => void {
  let timeout: NodeJS.Timeout | null = null

  return function (this: any, ...args: Parameters<T>) {
    if (timeout) {
      clearTimeout(timeout)
    }
    timeout = setTimeout(() => {
      func.apply(this, args)
    }, wait)
  }
}

export function rafThrottle<T extends (...args: any[]) => any>(
  func: T
): (...args: Parameters<T>) => void {
  let ticking = false
  let lastArgs: Parameters<T> | null = null
  let lastThis: any = null

  return function (this: any, ...args: Parameters<T>) {
    lastArgs = args
    lastThis = this

    if (!ticking) {
      ticking = true
      requestAnimationFrame(() => {
        func.apply(lastThis, lastArgs!)
        ticking = false
      })
    }
  }
}

export function limitData<T>(data: T[], maxLength: number, sortBy?: (item: T) => number): T[] {
  if (data.length <= maxLength) {
    return data
  }

  if (sortBy) {
    const sorted = [...data].sort((a, b) => sortBy(b) - sortBy(a))
    return sorted.slice(0, maxLength)
  }

  return data.slice(0, maxLength)
}

export function formatNumber(num: number): string {
  if (num >= 1e9) return (num / 1e9).toFixed(1) + 'B'
  if (num >= 1e6) return (num / 1e6).toFixed(1) + 'M'
  if (num >= 1e3) return (num / 1e3).toFixed(1) + 'K'
  return num.toString()
}
