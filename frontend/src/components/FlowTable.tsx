import { Table, Card, Tag, Button, Space } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { ReloadOutlined } from '@ant-design/icons'
import type { FlowEntry } from '../types'
import { formatBytes } from '../services/api'

interface FlowTableProps {
  data: FlowEntry[] | null
  loading: boolean
  onRefresh: () => void
}

const getProtocolColor = (protocol: string) => {
  switch (protocol) {
    case 'TCP':
      return 'blue'
    case 'UDP':
      return 'green'
    case 'ICMP':
      return 'orange'
    default:
      return 'default'
  }
}

const FlowTable: React.FC<FlowTableProps> = ({ data, loading, onRefresh }) => {
  const columns: ColumnsType<FlowEntry> = [
    {
      title: 'Source',
      dataIndex: 'source',
      key: 'source',
      width: 150,
      render: (text: string) => <code style={{ color: '#1890ff' }}>{text}</code>,
    },
    {
      title: 'Destination',
      dataIndex: 'destination',
      key: 'destination',
      width: 150,
      render: (text: string) => <code style={{ color: '#1890ff' }}>{text}</code>,
    },
    {
      title: 'Protocol',
      dataIndex: 'protocol',
      key: 'protocol',
      width: 100,
      render: (text: string) => (
        <Tag color={getProtocolColor(text)}>
          {text}
        </Tag>
      ),
    },
    {
      title: 'Packets',
      dataIndex: 'packets',
      key: 'packets',
      width: 120,
      sorter: (a, b) => a.packets - b.packets,
      defaultSortOrder: 'descend',
      render: (val: number) => val.toLocaleString(),
    },
    {
      title: 'Bytes',
      dataIndex: 'bytes',
      key: 'bytes',
      width: 120,
      sorter: (a, b) => a.bytes - b.bytes,
      render: (val: number) => (
        <span title={val.toLocaleString()}>
          {formatBytes(val)}
        </span>
      ),
    },
    {
      title: 'Last Seen',
      dataIndex: 'last_seen',
      key: 'last_seen',
      width: 180,
      render: (val: number) => {
        const date = new Date(Number(val) / 1000000)
        return date.toLocaleTimeString()
      },
    },
  ]

  return (
    <Card
      title="Active Flows"
      extra={
        <Space>
          <span style={{ fontSize: '12px', color: '#999' }}>
            {data ? `${data.length} flows` : '0 flows'}
          </span>
          <Button
            icon={<ReloadOutlined />}
            onClick={onRefresh}
            size="small"
          >
            Refresh
          </Button>
        </Space>
      }
    >
      <Table
        columns={columns}
        dataSource={data || []}
        rowKey={(record) => `${record.source}-${record.destination}-${record.protocol}`}
        loading={loading}
        pagination={{
          pageSize: 10,
          showSizeChanger: true,
          showQuickJumper: true,
          showTotal: (total) => `Total ${total} flows`,
        }}
        scroll={{ x: 800 }}
        size="small"
      />
    </Card>
  )
}

export default FlowTable
