package metrics

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ebpf-network-monitor/user-daemon/pkg/ebpf"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	maxCardinality     = 500
	maxTopologyNodes   = 200
	maxTopologyEdges   = 500
	maxHeatmapPoints   = 500
	aggregationWindow  = 1 * time.Second
)

type Metrics struct {
	TotalPackets       *prometheus.CounterVec
	TotalBytes         *prometheus.CounterVec
	PacketSize         *prometheus.HistogramVec
	LostSamples        prometheus.Counter
	ActiveFlows        prometheus.Gauge
	SamplingRate       prometheus.Gauge
	DroppedLabels      prometheus.Counter

	mu                sync.RWMutex
	flows             map[ebpf.FlowKey]ebpf.FlowStats
	aggregatedPackets map[string]uint64
	aggregatedBytes   map[string]uint64
	labelCount        int64

	heatmapData   []HeatmapPoint
	topologyData  TopologyData

	lastAggregation time.Time
}

type HeatmapPoint struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Bytes       uint64 `json:"bytes"`
	Packets     uint64 `json:"packets"`
}

type TopologyNode struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Type  string `json:"type"`
}

type TopologyEdge struct {
	Source      string `json:"source"`
	Target      string `json:"target"`
	Value       uint64 `json:"value"`
	Protocol    string `json:"protocol"`
	Packets     uint64 `json:"packets"`
}

type TopologyData struct {
	Nodes []TopologyNode `json:"nodes"`
	Edges []TopologyEdge `json:"edges"`
}

func NewMetrics() *Metrics {
	return &Metrics{
		TotalPackets: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "network_packets_total",
				Help: "Total number of network packets processed",
			},
			[]string{"protocol", "source", "destination"},
		),
		TotalBytes: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "network_bytes_total",
				Help: "Total number of bytes processed",
			},
			[]string{"protocol", "source", "destination"},
		),
		PacketSize: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "network_packet_size_bytes",
				Help:    "Distribution of packet sizes",
				Buckets: prometheus.ExponentialBuckets(64, 2, 10),
			},
			[]string{"protocol"},
		),
		LostSamples: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "network_lost_samples_total",
				Help: "Total number of lost perf buffer samples",
			},
		),
		ActiveFlows: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "network_active_flows",
				Help: "Number of active network flows",
			},
		),
		SamplingRate: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "network_sampling_rate",
				Help: "Current sampling rate (1/N)",
			},
		),
		DroppedLabels: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "network_dropped_labels_total",
				Help: "Number of label combinations dropped due to cardinality limits",
			},
		),
		flows:             make(map[ebpf.FlowKey]ebpf.FlowStats),
		aggregatedPackets: make(map[string]uint64, maxCardinality),
		aggregatedBytes:   make(map[string]uint64, maxCardinality),
		heatmapData:       make([]HeatmapPoint, 0),
		lastAggregation:   time.Now(),
	}
}

func (m *Metrics) Register() error {
	if err := prometheus.Register(m.TotalPackets); err != nil {
		return err
	}
	if err := prometheus.Register(m.TotalBytes); err != nil {
		return err
	}
	if err := prometheus.Register(m.PacketSize); err != nil {
		return err
	}
	if err := prometheus.Register(m.LostSamples); err != nil {
		return err
	}
	if err := prometheus.Register(m.ActiveFlows); err != nil {
		return err
	}
	if err := prometheus.Register(m.SamplingRate); err != nil {
		return err
	}
	if err := prometheus.Register(m.DroppedLabels); err != nil {
		return err
	}
	return nil
}

func (m *Metrics) ObservePacket(evt *ebpf.Event) {
	src := fmtIPv4(evt.Pkt.Saddr)
	dst := fmtIPv4(evt.Pkt.Daddr)
	proto := protoName(evt.Pkt.Protocol)

	if !m.tryAcquireLabel(proto, src, dst) {
		m.DroppedLabels.Inc()
		return
	}

	m.TotalPackets.WithLabelValues(proto, src, dst).Inc()
	m.TotalBytes.WithLabelValues(proto, src, dst).Add(float64(evt.Pkt.PayloadLen))
	m.PacketSize.WithLabelValues(proto).Observe(float64(evt.Pkt.PayloadLen))
}

func (m *Metrics) ObservePacketBatch(events []*ebpf.Event) {
	now := time.Now()
	shouldFlush := now.Sub(m.lastAggregation) >= aggregationWindow

	localAgg := make(map[string]uint64, len(events))
	localBytes := make(map[string]uint64, len(events))
	localSize := make(map[string][]float64, len(events))

	for _, evt := range events {
		src := fmtIPv4(evt.Pkt.Saddr)
		dst := fmtIPv4(evt.Pkt.Daddr)
		proto := protoName(evt.Pkt.Protocol)
		key := proto + "|" + src + "|" + dst

		localAgg[key]++
		localBytes[key] += uint64(evt.Pkt.PayloadLen)
		localSize[proto] = append(localSize[proto], float64(evt.Pkt.PayloadLen))
	}

	m.mu.Lock()
	for key, count := range localAgg {
		m.aggregatedPackets[key] += count
	}
	for key, bytes := range localBytes {
		m.aggregatedBytes[key] += bytes
	}
	m.mu.Unlock()

	if shouldFlush {
		m.flushAggregated(localSize)
		m.lastAggregation = now
	}
}

func (m *Metrics) flushAggregated(localSize map[string][]float64) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for key, packets := range m.aggregatedPackets {
		parts := splitKey(key)
		if len(parts) != 3 {
			continue
		}
		proto, src, dst := parts[0], parts[1], parts[2]

		if !m.tryAcquireLabelLocked(proto, src, dst) {
			m.DroppedLabels.Add(float64(packets))
			continue
		}

		m.TotalPackets.WithLabelValues(proto, src, dst).Add(float64(packets))
		m.TotalBytes.WithLabelValues(proto, src, dst).Add(float64(m.aggregatedBytes[key]))
	}

	for proto, sizes := range localSize {
		for _, size := range sizes {
			m.PacketSize.WithLabelValues(proto).Observe(size)
		}
	}

	m.aggregatedPackets = make(map[string]uint64, maxCardinality)
	m.aggregatedBytes = make(map[string]uint64, maxCardinality)
}

func splitKey(key string) []string {
	parts := make([]string, 0, 3)
	start := 0
	for i, c := range key {
		if c == '|' {
			parts = append(parts, key[start:i])
			start = i + 1
		}
	}
	if start < len(key) {
		parts = append(parts, key[start:])
	}
	return parts
}

func (m *Metrics) tryAcquireLabel(proto, src, dst string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tryAcquireLabelLocked(proto, src, dst)
}

func (m *Metrics) tryAcquireLabelLocked(proto, src, dst string) bool {
	key := proto + "|" + src + "|" + dst
	if _, exists := m.aggregatedPackets[key]; exists {
		return true
	}
	if atomic.LoadInt64(&m.labelCount) >= maxCardinality {
		return false
	}
	atomic.AddInt64(&m.labelCount, 1)
	return true
}

func (m *Metrics) UpdateSamplingRate(rate float64) {
	m.SamplingRate.Set(rate)
}

func (m *Metrics) UpdateFlows(flows map[ebpf.FlowKey]ebpf.FlowStats) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cutoff := uint64(time.Now().Add(-30 * time.Second).UnixNano())

	m.flows = make(map[ebpf.FlowKey]ebpf.FlowStats, len(flows))
	for k, v := range flows {
		if v.LastSeen > cutoff {
			m.flows[k] = v
		}
	}

	m.ActiveFlows.Set(float64(len(m.flows)))
	m.updateTopology()
	m.updateHeatmap()
}

func (m *Metrics) updateTopology() {
	type edgeWithBytes struct {
		edge TopologyEdge
		bytes uint64
	}

	nodesMap := make(map[string]bool)
	edgesList := make([]edgeWithBytes, 0, len(m.flows))

	for key, stats := range m.flows {
		src := fmtIPv4(key.Saddr)
		dst := fmtIPv4(key.Daddr)
		proto := protoName(key.Protocol)

		nodesMap[src] = true
		nodesMap[dst] = true

		edgesList = append(edgesList, edgeWithBytes{
			edge: TopologyEdge{
				Source:   src,
				Target:   dst,
				Value:    stats.Bytes,
				Protocol: proto,
				Packets:  stats.Packets,
			},
			bytes: stats.Bytes,
		})
	}

	if len(edgesList) > maxTopologyEdges {
		for i := 0; i < len(edgesList)-1; i++ {
			for j := i + 1; j < len(edgesList); j++ {
				if edgesList[j].bytes > edgesList[i].bytes {
					edgesList[i], edgesList[j] = edgesList[j], edgesList[i]
				}
			}
		}
		edgesList = edgesList[:maxTopologyEdges]

		nodesMap = make(map[string]bool)
		for _, e := range edgesList {
			nodesMap[e.edge.Source] = true
			nodesMap[e.edge.Target] = true
		}
	}

	edges := make([]TopologyEdge, 0, len(edgesList))
	for _, e := range edgesList {
		edges = append(edges, e.edge)
	}

	nodeList := make([]TopologyNode, 0, len(nodesMap))
	for id := range nodesMap {
		nodeList = append(nodeList, TopologyNode{
			ID:    id,
			Label: id,
			Type:  getNodeType(id),
		})
	}

	if len(nodeList) > maxTopologyNodes {
		type nodeWithConnections struct {
			node         TopologyNode
			connections  int
		}
		nodeConn := make([]nodeWithConnections, 0, len(nodeList))
		for _, n := range nodeList {
			connCount := 0
			for _, e := range edges {
				if e.Source == n.ID || e.Target == n.ID {
					connCount++
				}
			}
			nodeConn = append(nodeConn, nodeWithConnections{n, connCount})
		}

		for i := 0; i < len(nodeConn)-1; i++ {
			for j := i + 1; j < len(nodeConn); j++ {
				if nodeConn[j].connections > nodeConn[i].connections {
					nodeConn[i], nodeConn[j] = nodeConn[j], nodeConn[i]
				}
			}
		}

		nodeList = make([]TopologyNode, 0, maxTopologyNodes)
		for i := 0; i < maxTopologyNodes && i < len(nodeConn); i++ {
			nodeList = append(nodeList, nodeConn[i].node)
		}
	}

	m.topologyData = TopologyData{
		Nodes: nodeList,
		Edges: edges,
	}
}

func (m *Metrics) updateHeatmap() {
	type pointWithBytes struct {
		point HeatmapPoint
		bytes uint64
	}

	points := make([]pointWithBytes, 0, len(m.flows))
	for key, stats := range m.flows {
		points = append(points, pointWithBytes{
			point: HeatmapPoint{
				Source:      fmtIPv4(key.Saddr),
				Destination: fmtIPv4(key.Daddr),
				Bytes:       stats.Bytes,
				Packets:     stats.Packets,
			},
			bytes: stats.Bytes,
		})
	}

	if len(points) > maxHeatmapPoints {
		for i := 0; i < len(points)-1; i++ {
			for j := i + 1; j < len(points); j++ {
				if points[j].bytes > points[i].bytes {
					points[i], points[j] = points[j], points[i]
				}
			}
		}
		points = points[:maxHeatmapPoints]
	}

	heatmap := make([]HeatmapPoint, 0, len(points))
	for _, p := range points {
		heatmap = append(heatmap, p.point)
	}

	m.heatmapData = heatmap
}

func (m *Metrics) FlowsHandler(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	type FlowEntry struct {
		Source      string `json:"source"`
		Destination string `json:"destination"`
		Protocol    string `json:"protocol"`
		Packets     uint64 `json:"packets"`
		Bytes       uint64 `json:"bytes"`
		LastSeen    uint64 `json:"last_seen"`
	}

	flows := make([]FlowEntry, 0, len(m.flows))
	for k, v := range m.flows {
		flows = append(flows, FlowEntry{
			Source:      fmtIPv4(k.Saddr),
			Destination: fmtIPv4(k.Daddr),
			Protocol:    protoName(k.Protocol),
			Packets:     v.Packets,
			Bytes:       v.Bytes,
			LastSeen:    v.LastSeen,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(flows)
}

func (m *Metrics) TopologyHandler(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(m.topologyData)
}

func (m *Metrics) HeatmapHandler(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(m.heatmapData)
}

func fmtIPv4(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		byte(ip),
		byte(ip>>8),
		byte(ip>>16),
		byte(ip>>24),
	)
}

func protoName(proto uint8) string {
	switch proto {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	default:
		return fmt.Sprintf("Unknown(%d)", proto)
	}
}

func getNodeType(ip string) string {
	if ip == "0.0.0.0" || ip == "127.0.0.1" {
		return "local"
	}
	if ip[:3] == "10." || ip[:7] == "192.168" || ip[:4] == "172." {
		return "private"
	}
	return "public"
}
