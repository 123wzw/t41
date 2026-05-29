import { useEffect, useState } from 'react'
import { Card, Table, Button, Tag, Space, message, Modal } from 'antd'
import { WarningOutlined, DeleteOutlined, ReloadOutlined } from '@ant-design/icons'
import { fetchAlerts, fetchBannedIPs, unbanIP, uint32ToIP } from '../services/api'
import type { AttackAlert, BannedIP } from '../types'

export const SecurityAlert = () => {
  const [alerts, setAlerts] = useState<AttackAlert[]>([])
  const [bannedIPs, setBannedIPs] = useState<BannedIP[]>([])
  const [loading, setLoading] = useState(false)
  const [hasAlert, setHasAlert] = useState(false)

  const loadData = async () => {
    setLoading(true)
    try {
      const [alertsData, bannedData] = await Promise.all([
        fetchAlerts(),
        fetchBannedIPs()
      ])
      setAlerts(alertsData)
      setBannedIPs(bannedData)
      setHasAlert(alertsData.length > 0)
    } catch (error) {
      console.error('Failed to load security data:', error)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadData()
    const interval = setInterval(loadData, 5000)
    return () => clearInterval(interval)
  }, [])

  const handleUnban = async (ip: string) => {
    Modal.confirm({
      title: '确认解封',
      content: `确定要解封 IP ${ip} 吗？`,
      okText: '确认',
      cancelText: '取消',
      onOk: async () => {
        try {
          await unbanIP(ip)
          message.success(`IP ${ip} 已解封`)
          loadData()
        } catch (error) {
          message.error('解封失败')
        }
      },
    })
  }

  const alertColumns = [
    {
      title: '类型',
      dataIndex: 'Type',
      key: 'type',
      render: (type: number) => {
        if (type === 1) {
          return <Tag color="red">SYN Flood</Tag>
        }
        return <Tag>未知</Tag>
      },
    },
    {
      title: '攻击源 IP',
      dataIndex: 'Saddr',
      key: 'saddr',
      render: (saddr: number) => (
        <code>{uint32ToIP(saddr)}</code>
      ),
    },
    {
      title: 'SYN 包数',
      dataIndex: 'SynCount',
      key: 'synCount',
      render: (count: number) => (
        <span style={{ color: '#ff4d4f', fontWeight: 'bold' }}>{count.toLocaleString()}</span>
      ),
    },
    {
      title: '时间',
      dataIndex: 'Timestamp',
      key: 'timestamp',
      render: (ts: number) => new Date(Number(ts) / 1000000).toLocaleString(),
    },
  ]

  const bannedColumns = [
    {
      title: 'IP 地址',
      dataIndex: 'IP',
      key: 'ip',
      render: (ip: string) => <code>{ip}</code>,
    },
    {
      title: '封禁原因',
      dataIndex: 'Reason',
      key: 'reason',
      render: (reason: string) => <Tag color="orange">{reason}</Tag>,
    },
    {
      title: 'SYN 包数',
      dataIndex: 'SynCount',
      key: 'synCount',
    },
    {
      title: '封禁时间',
      dataIndex: 'BannedAt',
      key: 'bannedAt',
      render: (t: string) => new Date(t).toLocaleString(),
    },
    {
      title: '到期时间',
      dataIndex: 'ExpiresAt',
      key: 'expiresAt',
      render: (t: string) => new Date(t).toLocaleString(),
    },
    {
      title: '操作',
      key: 'action',
      render: (_: unknown, record: BannedIP) => (
        <Button
          type="link"
          danger
          icon={<DeleteOutlined />}
          onClick={() => handleUnban(record.IP)}
        >
          解封
        </Button>
      ),
    },
  ]

  return (
    <Space direction="vertical" style={{ width: '100%' }} size="large">
      <Card
        title={
          <Space>
            <WarningOutlined style={{ color: hasAlert ? '#ff4d4f' : '#52c41a' }} />
            <span>安全告警</span>
            {hasAlert && (
              <Tag color="red" pulse>
                有新告警
              </Tag>
            )}
          </Space>
        }
        extra={
          <Button
            size="small"
            icon={<ReloadOutlined />}
            onClick={loadData}
            loading={loading}
          >
            刷新
          </Button>
        }
      >
        <Table
          dataSource={alerts}
          columns={alertColumns}
          rowKey={(record, index) => `${record.Saddr}-${index}`}
          pagination={{ pageSize: 5 }}
          size="small"
          locale={{ emptyText: '暂无告警' }}
        />
      </Card>

      <Card
        title="封禁列表 (自动封禁)"
        style={{ marginTop: 16 }}
        extra={
          <Tag color="blue">{bannedIPs.length} 个 IP</Tag>
        }
      >
        <Table
          dataSource={bannedIPs}
          columns={bannedColumns}
          rowKey="IP"
          pagination={{ pageSize: 10 }}
          size="small"
          locale={{ emptyText: '暂无封禁 IP' }}
        />
      </Card>
    </Space>
  )
}
