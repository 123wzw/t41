import { useState, useEffect, useCallback, useRef, useMemo } from 'react'
import { Row, Col, Alert, Tag, Tabs } from 'antd'
import { WarningOutlined, DashboardOutlined, SafetyOutlined } from '@ant-design/icons'
import StatsCard from '../components/StatsCard'
import NetworkTopology from '../components/NetworkTopology'
import TrafficHeatmap from '../components/TrafficHeatmap'
import FlowTable from '../components/FlowTable'
import { SecurityAlert } from '../components/SecurityAlert'
import { fetchFlows, fetchTopology, fetchHeatmap, checkHealth } from '../services/api'
import { throttle, limitData } from '../utils/downsample'
import type { FlowEntry, TopologyData, HeatmapPoint, StatsSummary } from '../types'

const REFRESH_INTERVAL = 5000
const MAX_FLOWS_DISPLAY = 500
const MAX_RETRIES = 3

const Dashboard: React.FC = () => {
  const [flows, setFlows] = useState<FlowEntry[] | null>(null)
  const [topology, setTopology] = useState<TopologyData | null>(null)
  const [heatmap, setHeatmap] = useState<HeatmapPoint[] | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [backendHealth, setBackendHealth] = useState(true)
  const [samplingRate, setSamplingRate] = useState<number>(1)
  const [stats, setStats] = useState<StatsSummary>({
    totalFlows: 0,
    totalPackets: 0,
    totalBytes: 0,
    topProtocols: [],
  })

  const isMountedRef = useRef(true)
  const retryCountRef = useRef(0)
  const lastUpdateRef = useRef<number>(0)

  const calculateStats = useCallback((flowsData: FlowEntry[] | null): StatsSummary => {
    if (!flowsData || flowsData.length === 0) {
      return {
        totalFlows: 0,
        totalPackets: 0,
        totalBytes: 0,
        topProtocols: [],
      }
    }

    const protocolCounts = new Map<string, number>()
    let totalPackets = 0
    let totalBytes = 0

    flowsData.forEach((flow) => {
      totalPackets += flow.packets
      totalBytes += flow.bytes
      protocolCounts.set(flow.protocol, (protocolCounts.get(flow.protocol) || 0) + flow.bytes)
    })

    const topProtocols = Array.from(protocolCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([name, value]) => ({ name, value }))

    return {
      totalFlows: flowsData.length,
      totalPackets,
      totalBytes,
      topProtocols,
    }
  }, [])

  const processFlowsData = useCallback((data: FlowEntry[]): FlowEntry[] => {
    if (data.length <= MAX_FLOWS_DISPLAY) {
      return data
    }
    return limitData(
      data,
      MAX_FLOWS_DISPLAY,
      (flow) => flow.bytes
    )
  }, [])

  const loadData = useCallback(async () => {
    if (!isMountedRef.current) return

    const now = Date.now()
    if (now - lastUpdateRef.current < REFRESH_INTERVAL * 0.8) {
      return
    }
    lastUpdateRef.current = now

    try {
      const healthy = await checkHealth()

      if (!isMountedRef.current) return

      setBackendHealth(healthy)
      setError(null)

      if (!healthy) {
        if (retryCountRef.current < MAX_RETRIES) {
          retryCountRef.current++
          return
        }
        throw new Error('Backend service is not available')
      }

      retryCountRef.current = 0

      const [flowsData, topologyData, heatmapData] = await Promise.all([
        fetchFlows(),
        fetchTopology(),
        fetchHeatmap(),
      ])

      if (!isMountedRef.current) return

      const processedFlows = processFlowsData(flowsData)

      setFlows(processedFlows)
      setTopology(topologyData)
      setHeatmap(heatmapData)
      setStats(calculateStats(processedFlows))
    } catch (err) {
      if (!isMountedRef.current) return
      setError(err instanceof Error ? err.message : 'Failed to load data')
    } finally {
      if (isMountedRef.current) {
        setLoading(false)
      }
    }
  }, [calculateStats, processFlowsData])

  const throttledLoadData = useMemo(
    () => throttle(loadData, 1000),
    [loadData]
  )

  const handleRefresh = useCallback(() => {
    setLoading(true)
    lastUpdateRef.current = 0
    loadData()
  }, [loadData])

  useEffect(() => {
    isMountedRef.current = true
    loadData()

    const interval = setInterval(() => {
      if (isMountedRef.current) {
        throttledLoadData()
      }
    }, REFRESH_INTERVAL)

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible' && isMountedRef.current) {
        loadData()
      }
    }

    document.addEventListener('visibilitychange', handleVisibilityChange)

    return () => {
      isMountedRef.current = false
      clearInterval(interval)
      document.removeEventListener('visibilitychange', handleVisibilityChange)
    }
  }, [loadData, throttledLoadData])

  const statusBar = (
    <div style={{
      display: 'flex',
      justifyContent: 'space-between',
      alignItems: 'center',
      marginBottom: '16px',
      padding: '8px 12px',
      background: backendHealth ? '#f6ffed' : '#fff2f0',
      borderRadius: '6px',
      border: `1px solid ${backendHealth ? '#b7eb8f' : '#ffccc7'}`,
    }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
        <Tag color={backendHealth ? 'success' : 'error'}>
          {backendHealth ? '● Connected' : '● Disconnected'}
        </Tag>
        <Tag color="blue" icon={<DashboardOutlined />}>
          {flows ? `${flows.length} flows` : '0 flows'}
        </Tag>
        {samplingRate > 1 && (
          <Tag color="orange">
            Sampling: 1/{samplingRate}
          </Tag>
        )}
      </div>
      <div style={{ fontSize: '12px', color: '#8c8c8c' }}>
        Auto refresh: {REFRESH_INTERVAL / 1000}s
      </div>
    </div>
  )

  const tabItems = [
    {
      key: 'dashboard',
      label: (
        <span>
          <DashboardOutlined />
          监控面板
        </span>
      ),
      children: (
        <>
          <StatsCard stats={stats} />

          <Row gutter={[16, 16]} style={{ marginBottom: '24px' }}>
            <Col xs={24} lg={12}>
              <NetworkTopology
                data={topology}
                loading={loading}
                error={error}
              />
            </Col>
            <Col xs={24} lg={12}>
              <TrafficHeatmap
                data={heatmap}
                loading={loading}
                error={error}
              />
            </Col>
          </Row>

          <FlowTable
            data={flows}
            loading={loading}
            onRefresh={handleRefresh}
          />
        </>
      ),
    },
    {
      key: 'security',
      label: (
        <span>
          <SafetyOutlined />
          安全防护
        </span>
      ),
      children: <SecurityAlert />,
    },
  ]

  return (
    <div>
      {!backendHealth && (
        <Alert
          message="Backend Unavailable"
          description="The eBPF network daemon is not running. Please start the backend service to see live data."
          type="warning"
          showIcon
          icon={<WarningOutlined />}
          style={{ marginBottom: '16px' }}
        />
      )}

      {statusBar}

      <Tabs defaultActiveKey="dashboard" items={tabItems} />
    </div>
  )
}

export default Dashboard
