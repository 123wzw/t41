# eBPF Network Monitor Dashboard

基于 eBPF (Extended Berkeley Packet Filter) 技术的网络监控 Dashboard，提供实时网络流量可视化和 **SYN Flood 攻击检测与自动防护**。

## 项目架构

```
┌─────────────────────────────────────────────────────────────────┐
│                     Frontend (React)                              │
│  ┌─────────────┐  ┌─────────────┐  ┌────────────────────────┐  │
│  │  Topology   │  │  Heatmap    │  │  Security Dashboard    │  │
│  │    Graph    │  │             │  │  - Alerts / Bans       │  │
│  └─────────────┘  └─────────────┘  │  - Unban Button        │  │
│                                    └────────────────────────┘  │
└───────────────────────────────────┬─────────────────────────────┘
                                    │ HTTP/REST API
┌───────────────────────────────────▼─────────────────────────────┐
│                   User Daemon (Go)                                │
│  ┌────────────────┐  ┌──────────────┐  ┌──────────────────────┐ │
│  │  Perf Buffer   │  │  Metrics     │  │  Ban Manager         │ │
│  │   Reader       │  │  Aggregation │  │  - iptables Rules    │ │
│  │  - Events      │  │              │  │  - Auto-Unban        │ │
│  │  - Alerts      │  │              │  └──────────────────────┘ │
│  └────────────────┘  └──────────────┘  └──────────────────────┘ │
└───────────────────────────────────┬─────────────────────────────┘
                                    │ eBPF Maps / Perf Buffer
┌───────────────────────────────────▼─────────────────────────────┐
│                  Kernel Space (eBPF C)                            │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │  XDP Hook - Packet Capture & Parsing                     │   │
│  │  - Source IP / Destination IP                            │   │
│  │  - Protocol Type / TCP Flags                             │   │
│  │  - SYN Flood Detection (per-source)                      │   │
│  └──────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

## ✨ 安全防护特性

### SYN Flood 检测

- **内核态实时检测**：在 XDP hook 中统计每个源 IP 的 SYN 包数量
- **滑动窗口算法**：时间窗口内 SYN 包数超过阈值触发告警
- **可配置阈值**：
  - `--syn-flood-threshold`: 单 IP 时间窗口内 SYN 包阈值 (默认 1000)
  - `--syn-window-seconds`: 检测时间窗口 (默认 10 秒)

### 自动封禁

- **iptables 自动封禁**：检测到攻击后自动下发 DROP 规则
- **临时封禁**：默认 30 分钟后自动解封 (可配置 `--ban-duration`)
- **规则清理**：程序退出时自动清理 iptables 规则
- **手动解封**：前端提供一键解封按钮

### 前端安全面板

- **实时告警显示**：检测到攻击后立即显示
- **封禁列表管理**：查看当前封禁的 IP 列表
- **一键解封**：点击按钮即可解除 IP 封禁
- **自动刷新**：每 5 秒自动更新数据

## 模块说明

### 1. ebpf-kernel (C)

eBPF 内核模块，使用 XDP hook 捕获数据包：

- **文件**: [xdp_probe.c](file:///d:/桌面/biaozhu/bbiaozhun/t41/ebpf-kernel/src/xdp_probe.c)
- **功能**:
  - 在网卡驱动层面捕获数据包
  - 解析以太网帧和 IP 头
  - 提取源 IP、目的 IP、协议类型、包大小
  - 通过 perf buffer 发送到用户态
  - 在内核态维护 flow 统计信息（LRU Hash Map）

- **eBPF Maps**:
  - `events`: PERF_EVENT_ARRAY - 用于向用户态发送数据包事件
  - `flow_stats`: LRU_HASH - 存储 flow 统计（包数、字节数、最后出现时间）

### 2. user-daemon (Go)

用户态守护进程，负责数据聚合和指标暴露：

- **主程序**: [main.go](file:///d:/桌面/biaozhu/bbiaozhun/t41/user-daemon/cmd/daemon/main.go)
- **数据收集器**: [collector.go](file:///d:/桌面/biaozhu/bbiaozhun/t41/user-daemon/internal/collector/collector.go)
- **指标模块**: [metrics.go](file:///d:/桌面/biaozhu/bbiaozhun/t41/user-daemon/internal/metrics/metrics.go)

- **功能**:
  - 加载并附加 eBPF 程序到指定网卡
  - 读取 perf buffer 中的数据包事件
  - 定期从 eBPF map 中拉取 flow 统计
  - 聚合数据并暴露 Prometheus metrics
  - 提供 REST API 供前端调用

- **API 接口**:
  - `GET /metrics` - Prometheus 格式指标
  - `GET /api/flows` - 活跃 flow 列表 (JSON)
  - `GET /api/topology` - 网络拓扑数据 (JSON)
  - `GET /api/heatmap` - 热力图数据 (JSON)
  - `GET /health` - 健康检查

- **Prometheus Metrics**:
  - `network_packets_total` - 总数据包数（按协议、源、目的标签）
  - `network_bytes_total` - 总字节数（按协议、源、目的标签）
  - `network_packet_size_bytes` - 包大小分布直方图
  - `network_lost_samples_total` - perf buffer 丢失样本数
  - `network_active_flows` - 活跃 flow 数量

### 3. frontend (React)

前端 Dashboard，使用 ECharts 进行可视化：

- **主页面**: [Dashboard.tsx](file:///d:/桌面/biaozhu/bbiaozhun/t41/frontend/src/pages/Dashboard.tsx)
- **网络拓扑图**: [NetworkTopology.tsx](file:///d:/桌面/biaozhu/bbiaozhun/t41/frontend/src/components/NetworkTopology.tsx)
- **流量热力图**: [TrafficHeatmap.tsx](file:///d:/桌面/biaozhu/bbiaozhun/t41/frontend/src/components/TrafficHeatmap.tsx)

- **功能**:
  - 实时网络拓扑图（力导向图，可拖拽缩放）
  - 源-目的 IP 流量热力图
  - 活跃 flow 表格（支持排序、分页）
  - 统计卡片（活跃 flow 数、总包数、总字节、热门协议）
  - 每 5 秒自动刷新数据

## 系统要求

### 内核要求
- Linux Kernel >= 5.10 (支持 BPF CO-RE)
- 内核开启以下配置:
  - `CONFIG_BPF=y`
  - `CONFIG_BPF_SYSCALL=y`
  - `CONFIG_XDP_SOCKETS=y`
  - `CONFIG_BPF_LSM=y`
  - `CONFIG_DEBUG_INFO_BTF=y`

### 工具链
- clang >= 12 (编译 eBPF 程序)
- llvm >= 12
- Go >= 1.21
- Node.js >= 18
- npm >= 9

### 依赖库
- libbpf
- bpftool
- iproute2

## 快速开始

### 1. 安装依赖

**Ubuntu/Debian:**
```bash
sudo apt-get update
sudo apt-get install -y clang llvm libbpf-dev bpftool build-essential \
                        golang-go nodejs npm linux-headers-$(uname -r)
```

**CentOS/RHEL:**
```bash
sudo yum install -y clang llvm libbpf-devel bpftool make gcc \
                    golang nodejs npm kernel-devel-$(uname -r)
```

### 2. 构建所有组件

```bash
make all
```

或分别构建:
```bash
make ebpf      # 构建 eBPF 模块
make daemon    # 构建 Go 守护进程
make frontend  # 构建前端
```

### 3. 运行

**启动后端守护进程 (需要 root 权限):**
```bash
export INTERFACE=eth0   # 修改为你要监控的网卡
export METRICS_ADDR=:9090
make run-daemon
```

**启动前端开发服务器:**
```bash
make run-frontend
```

访问 `http://localhost:3000` 查看 Dashboard。

### 4. 集成 Prometheus (可选)

添加以下配置到 `prometheus.yml`:
```yaml
scrape_configs:
  - job_name: 'ebpf-network-monitor'
    static_configs:
      - targets: ['localhost:9090']
```

然后可以使用 Grafana 连接 Prometheus 进行更丰富的可视化。

## 使用说明

### 命令行参数

```bash
ebpf-network-daemon [flags]

Flags:
  -i, --interface string         Network interface to attach XDP program (default "eth0")
  -b, --bpf-obj string           Path to compiled BPF object file (default "../build/ebpf/xdp_probe.o")
  -m, --metrics-addr string      Address to expose Prometheus metrics (default ":9090")
  -s, --sampling-rate uint       Initial sampling rate (1/N), 1 means no sampling) (default 1)
      --perf-buffer-pages int    Number of pages for perf buffer (each page is 4KB) (default 64)
      --batch-size int           Batch size for processing perf events (default 1024)
      --max-flows int            Maximum number of flows to return via API (default 2000)
      --poll-interval duration   Interval to poll flow stats from eBPF map (default 5s)
      --adaptive-sampling        Enable adaptive sampling based on QPS (default true)
  -h, --help                     help for ebpf-network-daemon
```

### 高并发场景配置示例

**极高流量场景 (QPS > 50,000):**

```bash
sudo ./ebpf-network-daemon \
  -i eth0 \
  --sampling-rate 10 \
  --perf-buffer-pages 128 \
  --batch-size 2048 \
  --max-flows 1000 \
  --poll-interval 3s \
  --adaptive-sampling true
```

**中等流量场景 (QPS 5,000 - 20,000):**

```bash
sudo ./ebpf-network-daemon \
  -i eth0 \
  --sampling-rate 2 \
  --perf-buffer-pages 64 \
  --batch-size 1024 \
  --max-flows 2000
```

**低流量场景 (QPS < 2,000):**

```bash
sudo ./ebpf-network-daemon \
  -i eth0 \
  --sampling-rate 1 \
  --adaptive-sampling false
```

### 监控指标说明

新增的性能相关指标：

| 指标名 | 类型 | 说明 |
|--------|------|------|
| `network_sampling_ratio` | Gauge | 当前采样率 (1/N) |
| `network_dropped_labels_total` | Counter | 因基数限制丢弃的标签数 |
| `network_lost_samples_total` | Counter | Perf Buffer 丢包数 |

### 网络拓扑图

- 节点颜色：
  - 🔵 蓝色: 本地地址 (local)
  - 🟢 绿色: 私网地址 (private, 如 10.x, 192.168.x, 172.x)
  - 🟠 橙色: 公网地址 (public)

- 节点大小：与连接数成正比
- 连线粗细：与流量大小成正比
- 连线颜色：TCP (蓝), UDP (绿), 其他 (橙)
- 支持拖拽节点调整位置，滚轮缩放

### 流量热力图

- X 轴：源 IP 地址
- Y 轴：目的 IP 地址
- 颜色深度：流量大小（字节数）
- 鼠标悬停查看详细流量信息

## 性能特性

- **XDP 内核态处理**：数据包在网卡驱动层处理，性能极高
- **Perf Buffer**：高效的内核-用户态数据传输机制
- **LRU Map**：内核态自动管理 flow 缓存，避免内存溢出
- **批量读取**：定期拉取 flow 统计，降低系统开销
- **无锁并发**：使用原子操作和读写锁保证线程安全

## 故障排除

### 1. 无法附加 XDP 程序
```
error: failed to attach XDP program: operation not supported
```
- 检查网卡是否支持 XDP：`ethtool -i eth0`
- 尝试使用 generic mode（已默认启用）
- 确保内核版本 >= 5.10

### 2. 没有数据包显示
- 检查网卡是否有流量：`tcpdump -i eth0`
- 确认使用正确的网卡名称：`ip link show`
- 检查防火墙是否阻止流量

### 3. 前端无法连接后端
- 确认守护进程正在运行
- 检查端口 9090 是否被占用：`netstat -tlnp | grep 9090`
- 检查防火墙设置

## 目录结构

```
t41/
├── ebpf-kernel/
│   ├── headers/
│   │   └── common.h          # 公共数据结构定义
│   ├── src/
│   │   └── xdp_probe.c       # XDP eBPF 程序
│   └── Makefile
├── user-daemon/
│   ├── cmd/
│   │   └── daemon/
│   │       └── main.go       # 主程序入口
│   ├── internal/
│   │   ├── collector/
│   │   │   └── collector.go  # eBPF 数据收集器
│   │   └── metrics/
│   │       └── metrics.go    # 指标聚合和 API
│   ├── pkg/
│   │   └── ebpf/
│   │       └── types.go      # 数据类型定义
│   ├── go.mod
│   └── Makefile
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── StatsCard.tsx
│   │   │   ├── NetworkTopology.tsx
│   │   │   ├── TrafficHeatmap.tsx
│   │   │   └── FlowTable.tsx
│   │   ├── pages/
│   │   │   └── Dashboard.tsx
│   │   ├── services/
│   │   │   └── api.ts
│   │   ├── types/
│   │   │   └── index.ts
│   │   ├── App.tsx
│   │   └── main.tsx
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   └── Makefile
├── Makefile                  # 根目录构建脚本
└── README.md
```

## License

GPL-2.0 (与 eBPF 程序许可证一致)
