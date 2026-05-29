package collector

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"sync"
	"time"

	ebpfpkg "github.com/ebpf-network-monitor/user-daemon/pkg/ebpf"
)

type BanManager struct {
	bannedIPs   map[string]*ebpfpkg.BannedIP
	mu          sync.RWMutex
	banDuration time.Duration
	enabled     bool
	chainName   string
}

func NewBanManager(enabled bool, banDuration time.Duration) *BanManager {
	bm := &BanManager{
		bannedIPs:   make(map[string]*ebpfpkg.BannedIP),
		banDuration: banDuration,
		enabled:     enabled,
		chainName:   "EBPF_MONITOR",
	}

	if enabled {
		if err := bm.setupIptables(); err != nil {
			log.Printf("Warning: failed to setup iptables: %v", err)
		}
	}

	return bm
}

func (bm *BanManager) setupIptables() error {
	cmd := exec.Command("iptables", "-N", bm.chainName)
	cmd.Run()

	cmd = exec.Command("iptables", "-I", "INPUT", "-j", bm.chainName)
	cmd.Run()

	cmd = exec.Command("iptables", "-I", "FORWARD", "-j", bm.chainName)
	cmd.Run()

	return nil
}

func (bm *BanManager) cleanupIptables() {
	exec.Command("iptables", "-D", "INPUT", "-j", bm.chainName).Run()
	exec.Command("iptables", "-D", "FORWARD", "-j", bm.chainName).Run()
	exec.Command("iptables", "-F", bm.chainName).Run()
	exec.Command("iptables", "-X", bm.chainName).Run()
}

func (bm *BanManager) BanIP(ipStr string, reason string, synCount uint64) error {
	bm.mu.Lock()
	defer bm.mu.Unlock()

	if !bm.enabled {
		log.Printf("Ban disabled: would ban %s (reason: %s, syn: %d)", ipStr, reason, synCount)
		return nil
	}

	if _, exists := bm.bannedIPs[ipStr]; exists {
		log.Printf("IP %s already banned, updating", ipStr)
		bm.bannedIPs[ipStr].ExpiresAt = time.Now().Add(bm.banDuration)
		bm.bannedIPs[ipStr].SynCount = synCount
		return nil
	}

	cmd := exec.Command("iptables", "-A", bm.chainName, "-s", ipStr, "-j", "DROP")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to add iptables rule: %w", err)
	}

	banned := &ebpfpkg.BannedIP{
		IP:        ipStr,
		Reason:    reason,
		BannedAt:  time.Now(),
		ExpiresAt: time.Now().Add(bm.banDuration),
		SynCount:  synCount,
	}
	bm.bannedIPs[ipStr] = banned

	log.Printf("Banned IP %s: %s (SYN count: %d, expires: %v)",
		ipStr, reason, synCount, banned.ExpiresAt)

	return nil
}

func (bm *BanManager) UnbanIP(ipStr string) error {
	bm.mu.Lock()
	defer bm.mu.Unlock()

	if _, exists := bm.bannedIPs[ipStr]; !exists {
		return fmt.Errorf("IP %s not banned", ipStr)
	}

	if bm.enabled {
		cmd := exec.Command("iptables", "-D", bm.chainName, "-s", ipStr, "-j", "DROP")
		if err := cmd.Run(); err != nil {
			log.Printf("Warning: failed to remove iptables rule: %v", err)
		}
	}

	delete(bm.bannedIPs, ipStr)
	log.Printf("Unbanned IP: %s", ipStr)

	return nil
}

func (bm *BanManager) GetBannedIPs() []*ebpfpkg.BannedIP {
	bm.mu.RLock()
	defer bm.mu.RUnlock()

	result := make([]*ebpfpkg.BannedIP, 0, len(bm.bannedIPs))
	for _, ip := range bm.bannedIPs {
		result = append(result, ip)
	}
	return result
}

func (bm *BanManager) IsBanned(ipStr string) bool {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	_, exists := bm.bannedIPs[ipStr]
	return exists
}

func (bm *BanManager) cleanupExpired() {
	bm.mu.Lock()
	defer bm.mu.Unlock()

	now := time.Now()
	for ipStr, banned := range bm.bannedIPs {
		if now.After(banned.ExpiresAt) {
			if bm.enabled {
				exec.Command("iptables", "-D", bm.chainName, "-s", ipStr, "-j", "DROP").Run()
			}
			delete(bm.bannedIPs, ipStr)
			log.Printf("Expired ban removed: %s", ipStr)
		}
	}
}

func (bm *BanManager) StartCleanup(ctx interface{ Done() <-chan struct{} }) {
	ticker := time.NewTicker(1 * time.Minute)
	go func() {
		for {
			select {
			case <-ctx.Done():
				ticker.Stop()
				bm.cleanupIptables()
				return
			case <-ticker.C:
				bm.cleanupExpired()
			}
		}
	}()
}

func (bm *BanManager) HandleAlert(alert *ebpfpkg.AttackAlert) error {
	ipStr := net.IP{
		byte(alert.Saddr),
		byte(alert.Saddr >> 8),
		byte(alert.Saddr >> 16),
		byte(alert.Saddr >> 24),
	}.String()

	reason := "SYN Flood"
	if alert.Type == ebpfpkg.AlertSynFlood {
		reason = fmt.Sprintf("SYN Flood (%d SYN packets)", alert.SynCount)
	}

	return bm.BanIP(ipStr, reason, alert.SynCount)
}

func (bm *BanManager) GetBanDuration() time.Duration {
	return bm.banDuration
}

func (bm *BanManager) SetBanDuration(d time.Duration) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.banDuration = d
}
