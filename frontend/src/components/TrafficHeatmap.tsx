import { useMemo, useRef, useEffect } from 'react'
import { Card, Spin, Alert, Tag } from 'antd'
import ReactECharts from 'echarts-for-react'
import * as echarts from 'echarts'
import type { EChartsOption } from 'echarts'
import type { HeatmapPoint } from '../types'
import { limitData, rafThrottle } from '../utils/downsample'
import { formatBytes } from '../services/api'

const MAX_POINTS = 500
const MAX_IPS = 50

interface TrafficHeatmapProps {
  data: HeatmapPoint[] | null
  loading: boolean
  error: string | null
}

const TrafficHeatmap: React.FC<TrafficHeatmapProps> = ({ data, loading, error }) => {
  const chartRef = useRef<ReactECharts>(null)
  const chartInstanceRef = useRef<echarts.ECharts | null>(null)

  const { sampledData, ipList, useWebGL } = useMemo(() => {
    if (!data || data.length === 0) {
      return { sampledData: [], ipList: [], useWebGL: false }
    }

    let processed = data
    if (data.length > MAX_POINTS) {
      processed = limitData(
        data,
        MAX_POINTS,
        (point) => point.bytes
      )
    }

    const ipCounts = new Map<string, number>()
    processed.forEach((point) => {
      ipCounts.set(point.source, (ipCounts.get(point.source) || 0) + point.bytes)
      ipCounts.set(point.destination, (ipCounts.get(point.destination) || 0) + point.bytes)
    })

    let ips = Array.from(ipCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([ip]) => ip)

    if (ips.length > MAX_IPS) {
      ips = ips.slice(0, MAX_IPS)
    }

    const ipSet = new Set(ips)
    const filtered = processed.filter(
      (p) => ipSet.has(p.source) && ipSet.has(p.destination)
    )

    const totalElements = filtered.length
    return {
      sampledData: filtered,
      ipList: ips,
      useWebGL: totalElements > 200,
    }
  }, [data])

  const option = useMemo((): EChartsOption => {
    if (sampledData.length === 0) {
      return {}
    }

    const maxBytes = Math.max(...sampledData.map((d) => d.bytes), 1)
    const minBytes = Math.min(...sampledData.map((d) => d.bytes), 0)

    const heatmapData: Array<[number, number, number]> = sampledData.map((point) => {
      const x = ipList.indexOf(point.source)
      const y = ipList.indexOf(point.destination)
      return [x, y, point.bytes]
    })

    return {
      tooltip: {
        trigger: 'item',
        enterable: false,
        hideDelay: 100,
        transitionDuration: 0.15,
        formatter: rafThrottle((params: any) => {
          if (!params.data) return ''
          const src = ipList[params.data[0]]
          const dst = ipList[params.data[1]]
          const bytes = params.data[2]
          return `<strong>${src} → ${dst}</strong><br/>
                  Bytes: ${formatBytes(bytes)} (${bytes.toLocaleString()})`
        }) as any,
      },
      grid: {
        left: '120px',
        right: '80px',
        top: '30px',
        bottom: '100px',
      },
      xAxis: {
        type: 'category',
        data: ipList,
        splitArea: {
          show: true,
        },
        axisLabel: {
          rotate: 45,
          fontSize: ipList.length > 30 ? 8 : 10,
          interval: ipList.length > 30 ? Math.floor(ipList.length / 30) : 0,
          overflow: 'truncate',
          width: 80,
        },
        name: 'Source IP',
        nameLocation: 'middle',
        nameGap: 70,
        nameTextStyle: { fontSize: 11 },
      },
      yAxis: {
        type: 'category',
        data: ipList,
        splitArea: {
          show: true,
        },
        axisLabel: {
          fontSize: ipList.length > 30 ? 8 : 10,
          interval: ipList.length > 30 ? Math.floor(ipList.length / 30) : 0,
          overflow: 'truncate',
          width: 100,
        },
        name: 'Destination IP',
        nameLocation: 'middle',
        nameGap: 90,
        nameTextStyle: { fontSize: 11 },
      },
      visualMap: {
        min: minBytes,
        max: maxBytes,
        calculable: true,
        orient: 'horizontal',
        left: 'center',
        bottom: '0px',
        itemWidth: 15,
        itemHeight: 120,
        textStyle: { fontSize: 10 },
        inRange: {
          color: ['#f0f9eb', '#67e8f9', '#22d3ee', '#06b6d4', '#0891b2', '#0e7490', '#155e75', '#164e63'],
        },
        formatter: (value: number) => formatBytes(value),
      },
      animation: sampledData.length < 100,
      animationDuration: 300,
      series: [
        {
          name: 'Traffic',
          type: 'heatmap',
          data: heatmapData,
          progressive: 50,
          progressiveThreshold: 200,
          large: sampledData.length > 200,
          largeThreshold: 200,
          label: {
            show: sampledData.length < 50,
            formatter: (params: any) => formatBytes(params.data[2]),
            fontSize: 8,
            color: '#fff',
            textBorderColor: '#000',
            textBorderWidth: 0.5,
          },
          itemStyle: {
            borderWidth: 0,
          },
          emphasis: {
            itemStyle: {
              shadowBlur: 8,
              shadowColor: 'rgba(0, 0, 0, 0.4)',
            },
          },
          blendMode: 'source-over',
        },
      ],
    }
  }, [sampledData, ipList])

  useEffect(() => {
    if (chartRef.current) {
      chartInstanceRef.current = chartRef.current.getEchartsInstance()
    }
    return () => {
      if (chartInstanceRef.current) {
        chartInstanceRef.current.dispose()
      }
    }
  }, [])

  if (loading) {
    return (
      <Card title="Traffic Heatmap" style={{ height: '500px' }}>
        <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '400px' }}>
          <Spin size="large" />
        </div>
      </Card>
    )
  }

  if (error) {
    return (
      <Card title="Traffic Heatmap" style={{ height: '500px' }}>
        <Alert type="error" message={error} showIcon />
      </Card>
    )
  }

  if (sampledData.length === 0) {
    return (
      <Card title="Traffic Heatmap" style={{ height: '500px' }}>
        <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '400px', color: '#999' }}>
          No data available
        </div>
      </Card>
    )
  }

  return (
    <Card
      title="Traffic Heatmap"
      extra={
        <span style={{ fontSize: '12px', color: '#999' }}>
          {useWebGL && <Tag color="cyan" style={{ marginRight: 8 }}>WebGL</Tag>}
          {sampledData.length} points • {ipList.length} IPs
        </span>
      }
      style={{ height: '500px' }}
    >
      <ReactECharts
        ref={chartRef}
        option={option}
        style={{ height: '420px', width: '100%' }}
        notMerge={true}
        lazyUpdate={true}
        opts={{ renderer: useWebGL ? 'canvas' : 'canvas' }}
      />
    </Card>
  )
}

export default TrafficHeatmap
