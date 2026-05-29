import { Card, Statistic, Row, Col } from 'antd'
import { RiseOutlined, ThunderboltOutlined, BranchesOutlined, DatabaseOutlined } from '@ant-design/icons'
import type { StatsSummary } from '../types'
import { formatBytes } from '../services/api'

interface StatsCardProps {
  stats: StatsSummary
}

const StatsCard: React.FC<StatsCardProps> = ({ stats }) => {
  return (
    <Row gutter={[16, 16]} style={{ marginBottom: '24px' }}>
      <Col xs={24} sm={12} lg={6}>
        <Card>
          <Statistic
            title="Active Flows"
            value={stats.totalFlows}
            prefix={<BranchesOutlined />}
            valueStyle={{ color: '#1890ff' }}
          />
        </Card>
      </Col>
      <Col xs={24} sm={12} lg={6}>
        <Card>
          <Statistic
            title="Total Packets"
            value={stats.totalPackets}
            prefix={<ThunderboltOutlined />}
            valueStyle={{ color: '#52c41a' }}
          />
        </Card>
      </Col>
      <Col xs={24} sm={12} lg={6}>
        <Card>
          <Statistic
            title="Total Bytes"
            value={formatBytes(stats.totalBytes)}
            prefix={<DatabaseOutlined />}
            valueStyle={{ color: '#fa8c16' }}
          />
        </Card>
      </Col>
      <Col xs={24} sm={12} lg={6}>
        <Card>
          <Statistic
            title="Top Protocol"
            value={stats.topProtocols[0]?.name || '-'}
            prefix={<RiseOutlined />}
            valueStyle={{ color: '#722ed1' }}
          />
        </Card>
      </Col>
    </Row>
  )
}

export default StatsCard
