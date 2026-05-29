import { useMemo, useRef, useEffect } from 'react'
import { Card, Spin, Alert, Tag } from 'antd'
import ReactECharts from 'echarts-for-react'
import * as echarts from 'echarts'
import type { EChartsOption } from 'echarts'
import type { TopologyData } from '../types'
import { limitData, rafThrottle } from '../utils/downsample'
import { formatBytes } from '../services/api'

const MAX_NODES = 200
const MAX_EDGES = 500
const WEBL_THRESHOLD = 100

interface NetworkTopologyProps {
  data: TopologyData | null
  loading: boolean
  error: string | null
}

const getNodeColor = (type: string) => {
  switch (type) {
    case 'local':
      return '#1890ff'
    case 'private':
      return '#52c41a'
    case 'public':
      return '#fa8c16'
    default:
      return '#8c8c8c'
  }
}

const getNodeSize = (id: string, edges: TopologyData['edges']) => {
  let connections = 0
  edges.forEach((edge) => {
    if (edge.source === id || edge.target === id) {
      connections++
    }
  })
  return Math.max(20, Math.min(50, 20 + connections * 3))
}

const NetworkTopology: React.FC<NetworkTopologyProps> = ({ data, loading, error }) => {
  const chartRef = useRef<ReactECharts>(null)
  const chartInstanceRef = useRef<echarts.ECharts | null>(null)

  const { sampledData, useWebGL } = useMemo(() => {
    if (!data || data.nodes.length === 0) {
      return { sampledData: null, useWebGL: false }
    }

    let sampledEdges = data.edges
    if (data.edges.length > MAX_EDGES) {
      sampledEdges = limitData(
        data.edges,
        MAX_EDGES,
        (edge) => edge.value
      )
    }

    const nodeIds = new Set<string>()
    sampledEdges.forEach((edge) => {
      nodeIds.add(edge.source)
      nodeIds.add(edge.target)
    })

    let sampledNodes = data.nodes.filter((node) => nodeIds.has(node.id))
    if (sampledNodes.length > MAX_NODES) {
      const nodeConn = sampledNodes.map((node) => ({
        node,
        connections: sampledEdges.filter(
          (e) => e.source === node.id || e.target === node.id
        ).length,
      }))
      nodeConn.sort((a, b) => b.connections - a.connections)
      sampledNodes = nodeConn.slice(0, MAX_NODES).map((nc) => nc.node)

      const keepIds = new Set(sampledNodes.map((n) => n.id))
      sampledEdges = sampledEdges.filter(
        (e) => keepIds.has(e.source) && keepIds.has(e.target)
      )
    }

    const totalElements = sampledNodes.length + sampledEdges.length
    return {
      sampledData: {
        nodes: sampledNodes,
        edges: sampledEdges,
      },
      useWebGL: totalElements > WEBL_THRESHOLD,
    }
  }, [data])

  const option = useMemo((): EChartsOption => {
    if (!sampledData) {
      return {}
    }

    const nodes = sampledData.nodes.map((node) => ({
      id: node.id,
      name: node.label,
      symbolSize: getNodeSize(node.id, sampledData.edges),
      itemStyle: {
        color: getNodeColor(node.type),
        borderColor: '#fff',
        borderWidth: 2,
      },
      label: {
        show: sampledData.nodes.length < 100,
        fontSize: 9,
        color: '#333',
      },
      category: node.type,
      value: sampledData.edges.filter(
        (e) => e.source === node.id || e.target === node.id
      ).reduce((sum, e) => sum + e.value, 0),
    }))

    const links = sampledData.edges.map((edge) => ({
      source: edge.source,
      target: edge.target,
      value: edge.value,
      lineStyle: {
        width: Math.max(0.5, Math.min(8, Math.log10(edge.value + 1))),
        color: edge.protocol === 'TCP' ? '#1890ff' : edge.protocol === 'UDP' ? '#52c41a' : '#fa8c16',
        opacity: 0.4,
        curveness: 0.05,
      },
      emphasis: {
        lineStyle: {
          opacity: 1,
          width: 4,
        },
      },
    }))

    return {
      tooltip: {
        trigger: 'item',
        enterable: false,
        hideDelay: 100,
        formatter: rafThrottle((params: any) => {
          if (params.dataType === 'node') {
            const connCount = sampledData.edges.filter(
              (e) => e.source === params.name || e.target === params.name
            ).length
            const totalBytes = sampledData.edges
              .filter((e) => e.source === params.name || e.target === params.name)
              .reduce((sum, e) => sum + e.value, 0)
            return `<strong>${params.name}</strong><br/>
                    Type: ${params.data.category}<br/>
                    Connections: ${connCount}<br/>
                    Traffic: ${formatBytes(totalBytes)}`
          } else if (params.dataType === 'edge') {
            const edge = sampledData.edges.find(
              (e) => e.source === params.data.source && e.target === params.data.target
            )
            return `<strong>${params.data.source} → ${params.data.target}</strong><br/>
                    Protocol: ${edge?.protocol || 'N/A'}<br/>
                    Bytes: ${formatBytes(edge?.value || 0)}<br/>
                    Packets: ${edge?.packets?.toLocaleString() || 0}`
          }
          return ''
        }) as any,
      },
      legend: {
        data: [
          { name: 'local', icon: 'circle' },
          { name: 'private', icon: 'circle' },
          { name: 'public', icon: 'circle' },
        ],
        top: 8,
        right: 10,
        itemWidth: 10,
        itemHeight: 10,
        textStyle: { fontSize: 11 },
      },
      animation: sampledData.nodes.length < 100,
      animationDuration: 500,
      animationEasingUpdate: 'quinticInOut',
      series: [
        {
          type: 'graph',
          layout: 'force',
          large: sampledData.nodes.length > 50,
          data: nodes,
          links: links,
          categories: [
            { name: 'local', itemStyle: { color: getNodeColor('local') } },
            { name: 'private', itemStyle: { color: getNodeColor('private') } },
            { name: 'public', itemStyle: { color: getNodeColor('public') } },
          ],
          roam: true,
          draggable: true,
          progressiveThreshold: 200,
          progressive: 100,
          label: {
            position: 'right',
            formatter: '{b}',
          },
          lineStyle: {
            color: 'source',
            curveness: 0.05,
          },
          emphasis: {
            focus: 'adjacency',
            lineStyle: {
              width: 4,
            },
          },
          force: {
            repulsion: sampledData.nodes.length > 100 ? 200 : 400,
            edgeLength: sampledData.nodes.length > 100 ? [30, 100] : [80, 150],
            gravity: 0.1,
            friction: 0.6,
          },
        },
      ],
    }
  }, [sampledData])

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
      <Card title="Network Topology" style={{ height: '500px' }}>
        <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '400px' }}>
          <Spin size="large" />
        </div>
      </Card>
    )
  }

  if (error) {
    return (
      <Card title="Network Topology" style={{ height: '500px' }}>
        <Alert type="error" message={error} showIcon />
      </Card>
    )
  }

  if (!sampledData || sampledData.nodes.length === 0) {
    return (
      <Card title="Network Topology" style={{ height: '500px' }}>
        <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '400px', color: '#999' }}>
          No data available
        </div>
      </Card>
    )
  }

  return (
    <Card
      title="Network Topology"
      extra={
        <span style={{ fontSize: '12px', color: '#999' }}>
          {useWebGL && <Tag color="cyan" style={{ marginRight: 8 }}>WebGL</Tag>}
          {sampledData.nodes.length} nodes • {sampledData.edges.length} edges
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

export default NetworkTopology
