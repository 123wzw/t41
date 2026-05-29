package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ebpf-network-monitor/user-daemon/internal/collector"
	"github.com/ebpf-network-monitor/user-daemon/internal/metrics"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spf13/cobra"
)

var (
	iface             string
	bpfObj            string
	metricsAddr       string
	samplingRate      uint32
	perfBufferPages   int
	batchSize         int
	maxFlows          int
	pollInterval      time.Duration
	adaptiveSampling  bool
	enableAutoBan     bool
	banDuration       time.Duration
	synFloodThreshold uint32
	synWindowSeconds  uint32
)

var rootCmd = &cobra.Command{
	Use:   "ebpf-network-daemon",
	Short: "eBPF Network Monitoring Daemon",
	Long: `High-performance eBPF-based network monitoring daemon with adaptive sampling,
batching, SYN flood detection, automatic IP banning, and Prometheus metrics export.
Optimized for high-traffic environments.`,
	Run:   runDaemon,
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&iface, "interface", "i", "eth0", "Network interface to attach XDP program")
	rootCmd.PersistentFlags().StringVarP(&bpfObj, "bpf-obj", "b", "../build/ebpf/xdp_probe.o", "Path to compiled BPF object file")
	rootCmd.PersistentFlags().StringVarP(&metricsAddr, "metrics-addr", "m", ":9090", "Address to expose Prometheus metrics")
	rootCmd.PersistentFlags().Uint32VarP(&samplingRate, "sampling-rate", "s", 1, "Initial sampling rate (1/N), 1 means no sampling)")
	rootCmd.PersistentFlags().IntVar(&perfBufferPages, "perf-buffer-pages", 64, "Number of pages for perf buffer (each page is 4KB")
	rootCmd.PersistentFlags().IntVar(&batchSize, "batch-size", 1024, "Batch size for processing perf events")
	rootCmd.PersistentFlags().IntVar(&maxFlows, "max-flows", 2000, "Maximum number of flows to return via API")
	rootCmd.PersistentFlags().DurationVar(&pollInterval, "poll-interval", 5*time.Second, "Interval to poll flow stats from eBPF map")
	rootCmd.PersistentFlags().BoolVar(&adaptiveSampling, "adaptive-sampling", true, "Enable adaptive sampling based on QPS")
	rootCmd.PersistentFlags().BoolVar(&enableAutoBan, "enable-auto-ban", true, "Enable automatic IP banning on attack detection")
	rootCmd.PersistentFlags().DurationVar(&banDuration, "ban-duration", 30*time.Minute, "Duration for IP bans")
	rootCmd.PersistentFlags().Uint32Var(&synFloodThreshold, "syn-flood-threshold", 1000, "SYN packets per window threshold for flood detection")
	rootCmd.PersistentFlags().Uint32Var(&synWindowSeconds, "syn-window-seconds", 10, "Time window in seconds for SYN flood detection")
}

func runDaemon(cmd *cobra.Command, args []string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log.Printf("Starting eBPF Network Monitoring Daemon")
	log.Printf("==================================================")
	log.Printf("Interface:         %s", iface)
	log.Printf("BPF Object:        %s", bpfObj)
	log.Printf("Metrics Address:   %s", metricsAddr)
	log.Printf("Sampling Rate:     1/%d", samplingRate)
	log.Printf("Perf Buffer Pages: %d (%d KB)", perfBufferPages, perfBufferPages*4)
	log.Printf("Batch Size:        %d", batchSize)
	log.Printf("Max Flows:         %d", maxFlows)
	log.Printf("Poll Interval:     %v", pollInterval)
	log.Printf("Adaptive Sampling: %v", adaptiveSampling)
	log.Printf("Auto Ban:          %v", enableAutoBan)
	log.Printf("Ban Duration:      %v", banDuration)
	log.Printf("SYN Threshold:     %d/%ds", synFloodThreshold, synWindowSeconds)
	log.Printf("==================================================")

	cfg := collector.Config{
		Interface:         iface,
		BPFObjPath:        bpfObj,
		SamplingRate:      samplingRate,
		PerfBufferPages:   perfBufferPages,
		BatchSize:         batchSize,
		MaxFlows:          maxFlows,
		PollInterval:      pollInterval,
		AdaptiveSampling:  adaptiveSampling,
		EnableAutoBan:     enableAutoBan,
		BanDuration:       banDuration,
		SynFloodThreshold: synFloodThreshold,
		SynWindowSeconds:  synWindowSeconds,
	}

	m := metrics.NewMetrics()
	if err := m.Register(); err != nil {
		log.Fatalf("Failed to register metrics: %v", err)
	}
	m.UpdateSamplingRate(float64(samplingRate))

	c, err := collector.NewCollector(cfg, m)
	if err != nil {
		log.Fatalf("Failed to create collector: %v", err)
	}
	defer c.Close()

	if err := c.Start(ctx); err != nil {
		log.Fatalf("Failed to start collector: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/api/flows", m.FlowsHandler)
	mux.HandleFunc("/api/topology", m.TopologyHandler)
	mux.HandleFunc("/api/heatmap", m.HeatmapHandler)
	mux.HandleFunc("/api/alerts", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(c.GetAlerts())
	})
	mux.HandleFunc("/api/banned", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(c.GetBannedIPs())
	})
	mux.HandleFunc("/api/unban", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		if r.Method != "POST" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		var req struct {
			IP string `json:"ip"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		if req.IP == "" {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "ip is required"})
			return
		}

		if err := c.UnbanIP(req.IP); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		json.NewEncoder(w).Encode(map[string]string{"status": "ok", "ip": req.IP})
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	server := &http.Server{
		Addr:    metricsAddr,
		Handler: mux,
	}

	go func() {
		log.Printf("Metrics server listening on %s", metricsAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Metrics server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("Shutting down...")
	cancel()

	if err := server.Shutdown(context.Background()); err != nil {
		log.Printf("Server shutdown error: %v", err)
	}

	log.Println("Daemon stopped")
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
