package collector

import (
	"context"
	"fmt"
	"log"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/ebpf-network-monitor/user-daemon/internal/metrics"
	ebpfpkg "github.com/ebpf-network-monitor/user-daemon/pkg/ebpf"
	"github.com/vishvananda/netlink"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -type packet_info -type flow_key -type flow_stats -type attack_alert -type syn_stats bpf ../../ebpf-kernel/src/xdp_probe.c -- -I../../ebpf-kernel/headers

const (
	batchSize        = 1024
	perfBufferPages  = 64
	ringBufferSize   = 1 << 20
	maxFlowsReturned = 2000
	maxMetricsLabels = 500
	defaultBanDuration = 30 * time.Minute
)

type Config struct {
	Interface        string
	BPFObjPath       string
	SamplingRate     uint32
	PerfBufferPages  int
	BatchSize        int
	MaxFlows         int
	PollInterval     time.Duration
	AdaptiveSampling bool
	EnableAutoBan    bool
	BanDuration      time.Duration
	SynFloodThreshold uint32
	SynWindowSeconds uint32
}

type Collector struct {
	cfg             Config
	metrics         *metrics.Metrics
	objs            bpfObjects
	link            link.Link
	perfReader      *perf.Reader
	alertReader     *perf.Reader
	eventCount      uint64
	ringBuffer      []*ebpfpkg.Event
	ringHead        uint64
	ringTail        uint64
	ringMask        uint64
	batchPool       sync.Pool
	activeLabels    int64
	banManager      *BanManager
	alerts          []*ebpfpkg.AttackAlert
	alertMu         sync.RWMutex
}

func NewCollector(cfg Config, m *metrics.Metrics) (*Collector, error) {
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = batchSize
	}
	if cfg.PerfBufferPages <= 0 {
		cfg.PerfBufferPages = perfBufferPages
	}
	if cfg.SamplingRate <= 0 {
		cfg.SamplingRate = 1
	}
	if cfg.BanDuration <= 0 {
		cfg.BanDuration = defaultBanDuration
	}
	if cfg.SynFloodThreshold <= 0 {
		cfg.SynFloodThreshold = 1000
	}
	if cfg.SynWindowSeconds <= 0 {
		cfg.SynWindowSeconds = 10
	}

	ringSize := uint64(ringBufferSize)
	return &Collector{
		cfg:        cfg,
		metrics:    m,
		ringBuffer: make([]*ebpfpkg.Event, ringSize),
		ringMask:   ringSize - 1,
		batchPool: sync.Pool{
			New: func() interface{} {
				return make([]*ebpfpkg.Event, 0, cfg.BatchSize)
			},
		},
		banManager: NewBanManager(cfg.EnableAutoBan, cfg.BanDuration),
		alerts:   make([]*ebpfpkg.AttackAlert, 0, 100),
	}, nil
}

func (c *Collector) Start(ctx context.Context) error {
	spec, err := ebpf.LoadCollectionSpec(c.cfg.BPFObjPath)
	if err != nil {
		return fmt.Errorf("failed to load BPF object: %w", err)
	}

	constants := map[string]interface{}{
		"sampling_rate": c.cfg.SamplingRate,
	}
	if spec.Variables["syn_flood_threshold"] != nil {
		constants["syn_flood_threshold"] = c.cfg.SynFloodThreshold
	}
	if spec.Variables["syn_window_seconds"] != nil {
		constants["syn_window_seconds"] = c.cfg.SynWindowSeconds
	}
	if err := spec.RewriteConstants(constants); err != nil {
		log.Printf("warning: failed to rewrite constants: %v", err)
	}

	if err := spec.LoadAndAssign(&c.objs, &ebpf.CollectionOptions{}); err != nil {
		return fmt.Errorf("failed to load and assign BPF objects: %w", err)
	}

	iface, err := netlink.LinkByName(c.cfg.Interface)
	if err != nil {
		return fmt.Errorf("failed to get interface %s: %w", c.cfg.Interface, err)
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   c.objs.XdpPacketProbe,
		Interface: iface.Attrs().Index,
		Flags:     link.XDPGenericMode,
	})
	if err != nil {
		return fmt.Errorf("failed to attach XDP program: %w", err)
	}
	c.link = l

	pr, err := perf.NewReader(c.objs.Events, os.Getpagesize()*c.cfg.PerfBufferPages)
	if err != nil {
		return fmt.Errorf("failed to create perf reader: %w", err)
	}
	c.perfReader = pr

	ar, err := perf.NewReader(c.objs.Alerts, os.Getpagesize()*8)
	if err != nil {
		return fmt.Errorf("failed to create alert perf reader: %w", err)
	}
	c.alertReader = ar

	go c.readPerfEvents(ctx)
	go c.readAlerts(ctx)
	go c.processBatch(ctx)
	go c.pollFlowStats(ctx)
	if c.cfg.AdaptiveSampling {
		go c.adaptiveSampling(ctx)
	}
	c.banManager.StartCleanup(ctx)

	log.Printf("XDP program attached to %s", c.cfg.Interface)
	log.Printf("Perf buffer: %d pages, batch size: %d, initial sampling rate: 1/%d",
		c.cfg.PerfBufferPages, c.cfg.BatchSize, c.cfg.SamplingRate)
	log.Printf("Max flows: %d, poll interval: %v, adaptive sampling: %v",
		c.cfg.MaxFlows, c.cfg.PollInterval, c.cfg.AdaptiveSampling)
	log.Printf("Auto-ban: %v, ban duration: %v",
		c.cfg.EnableAutoBan, c.cfg.BanDuration)
	log.Printf("SYN flood threshold: %d, window: %ds",
		c.cfg.SynFloodThreshold, c.cfg.SynWindowSeconds)
	return nil
}

func (c *Collector) readPerfEvents(ctx context.Context) {
	recordPool := sync.Pool{
		New: func() interface{} {
			return &perf.Record{}
		},
	}

	for {
		select {
		case <-ctx.Done():
			return
		default:
			rec := recordPool.Get().(*perf.Record)
			err := c.perfReader.ReadInto(rec)
			if err != nil {
				recordPool.Put(rec)
				if perf.IsClosed(err) {
					return
				}
				log.Printf("perf read error: %v", err)
				continue
			}

			if rec.LostSamples > 0 {
				atomic.AddUint64(&c.eventCount, uint64(rec.LostSamples))
				c.metrics.LostSamples.Add(float64(rec.LostSamples))
				log.Printf("lost %d samples (total lost: %d)", rec.LostSamples,
					uint64(atomic.LoadUint64(&c.eventCount)))
			}

			evt, err := ebpfpkg.ParseEvent(rec.RawSample)
			recordPool.Put(rec)

			if err != nil {
				log.Printf("parse event error: %v", err)
				continue
			}

			atomic.AddUint64(&c.eventCount, 1)

			head := atomic.AddUint64(&c.ringHead, 1) - 1
			c.ringBuffer[head&c.ringMask] = evt

			runtime.Gosched()
		}
	}
}

func (c *Collector) processBatch(ctx context.Context) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			batch := c.batchPool.Get().([]*ebpfpkg.Event)[:0]
			head := atomic.LoadUint64(&c.ringHead)
			tail := atomic.LoadUint64(&c.ringTail)

			count := head - tail
			if count == 0 {
				continue
			}

			if count > uint64(cap(batch)) {
				count = uint64(cap(batch))
			}

			for i := uint64(0); i < count; i++ {
				idx := (tail + i) & c.ringMask
				if evt := c.ringBuffer[idx]; evt != nil {
					batch = append(batch, evt)
					c.ringBuffer[idx] = nil
				}
			}

			atomic.StoreUint64(&c.ringTail, tail+count)

			if len(batch) > 0 {
				c.metrics.ObservePacketBatch(batch)

				for i := range batch {
					batch[i] = nil
				}
			}

			c.batchPool.Put(batch[:0])
		}
	}
}

func (c *Collector) pollFlowStats(ctx context.Context) {
	ticker := time.NewTicker(c.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.aggregatePerCPUStats()
		}
	}
}

func (c *Collector) aggregatePerCPUStats() {
	iter := c.objs.FlowStats.Iterate()
	var key ebpfpkg.FlowKey
	var cpuStats []ebpfpkg.FlowStats

	aggregated := make(map[ebpfpkg.FlowKey]ebpfpkg.FlowStats, 4096)

	for iter.Next(&key, &cpuStats) {
		aggregate := ebpfpkg.FlowStats{}
		for _, stats := range cpuStats {
			aggregate.Packets += stats.Packets
			aggregate.Bytes += stats.Bytes
			if stats.LastSeen > aggregate.LastSeen {
				aggregate.LastSeen = stats.LastSeen
			}
		}
		aggregated[key] = aggregate
	}

	if err := iter.Err(); err != nil {
		log.Printf("flow stats iteration error: %v", err)
		return
	}

	if len(aggregated) > c.cfg.MaxFlows {
		type flowWithBytes struct {
			key   ebpfpkg.FlowKey
			stats ebpfpkg.FlowStats
		}
		topFlows := make([]flowWithBytes, 0, len(aggregated))
		for k, v := range aggregated {
			topFlows = append(topFlows, flowWithBytes{k, v})
		}

		for i := 0; i < len(topFlows)-1; i++ {
			for j := i + 1; j < len(topFlows); j++ {
				if topFlows[j].stats.Bytes > topFlows[i].stats.Bytes {
					topFlows[i], topFlows[j] = topFlows[j], topFlows[i]
				}
			}
		}

		trimmed := make(map[ebpfpkg.FlowKey]ebpfpkg.FlowStats, c.cfg.MaxFlows)
		for i := 0; i < c.cfg.MaxFlows && i < len(topFlows); i++ {
			trimmed[topFlows[i].key] = topFlows[i].stats
		}
		aggregated = trimmed
	}

	c.metrics.UpdateFlows(aggregated)
}

func (c *Collector) adaptiveSampling(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	var prevCount uint64

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			currentCount := atomic.LoadUint64(&c.eventCount)
			eventsPerSec := (currentCount - prevCount) / 10
			prevCount = currentCount

			var newRate uint32 = 1
			switch {
			case eventsPerSec > 100000:
				newRate = 100
			case eventsPerSec > 50000:
				newRate = 50
			case eventsPerSec > 20000:
				newRate = 20
			case eventsPerSec > 10000:
				newRate = 10
			case eventsPerSec > 5000:
				newRate = 5
			case eventsPerSec > 2000:
				newRate = 2
			}

			if newRate != c.cfg.SamplingRate {
				log.Printf("adaptive sampling: QPS=%d, adjusting rate from 1/%d to 1/%d",
					eventsPerSec, c.cfg.SamplingRate, newRate)
				c.cfg.SamplingRate = newRate
				c.metrics.UpdateSamplingRate(float64(newRate))
			}
		}
	}
}

func (c *Collector) readAlerts(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
			record, err := c.alertReader.Read()
			if err != nil {
				if err == perf.ErrClosed {
					return
				}
				log.Printf("alert perf read error: %v", err)
				continue
			}

			if record.LostSamples > 0 {
				log.Printf("lost %d alert samples", record.LostSamples)
			}

			alert, err := ebpfpkg.ParseAlert(record.RawSample)
			if err != nil {
				log.Printf("failed to parse alert: %v", err)
				continue
			}

			c.alertMu.Lock()
			c.alerts = append(c.alerts, alert)
			if len(c.alerts) > 100 {
				c.alerts = c.alerts[1:]
			}
			c.alertMu.Unlock()

			ipStr := ebpfpkg.IPv4ToString(alert.Saddr)
			log.Printf("ALERT: SYN Flood detected from %s (%d SYN packets)",
				ipStr, alert.SynCount)

			if err := c.banManager.HandleAlert(alert); err != nil {
				log.Printf("failed to handle alert: %v", err)
			}
		}
	}
}

func (c *Collector) GetAlerts() []*ebpfpkg.AttackAlert {
	c.alertMu.RLock()
	defer c.alertMu.RUnlock()
	result := make([]*ebpfpkg.AttackAlert, len(c.alerts))
	copy(result, c.alerts)
	return result
}

func (c *Collector) GetBannedIPs() []*ebpfpkg.BannedIP {
	return c.banManager.GetBannedIPs()
}

func (c *Collector) UnbanIP(ip string) error {
	return c.banManager.UnbanIP(ip)
}

func (c *Collector) Close() {
	if c.perfReader != nil {
		c.perfReader.Close()
	}
	if c.alertReader != nil {
		c.alertReader.Close()
	}
	if c.link != nil {
		c.link.Close()
	}
	c.objs.Close()
}
