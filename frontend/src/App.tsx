import { Layout, Typography, Space, Badge } from 'antd'
import { DashboardOutlined, ApiOutlined } from '@ant-design/icons'
import Dashboard from './pages/Dashboard'

const { Header, Content } = Layout
const { Title } = Typography

function App() {
  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Header
        style={{
          background: '#001529',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '0 24px',
        }}
      >
        <Space>
          <DashboardOutlined style={{ color: '#fff', fontSize: '24px' }} />
          <Title level={3} style={{ color: '#fff', margin: 0 }}>
            eBPF Network Monitor
          </Title>
        </Space>
        <Space>
          <Badge status="processing" text="Live" />
          <ApiOutlined style={{ color: '#fff', fontSize: '18px' }} />
        </Space>
      </Header>
      <Content style={{ padding: '24px' }}>
        <Dashboard />
      </Content>
    </Layout>
  )
}

export default App
