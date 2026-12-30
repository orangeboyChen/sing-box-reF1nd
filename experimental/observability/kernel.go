package observability

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Management wraps a handler inside the existing management authentication middleware.
type authKey struct{}

func Management(next http.Handler, secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if secret != "" && r.Header.Get("Authorization") == "Bearer "+secret {
			r = r.WithContext(context.WithValue(r.Context(), authKey{}, true))
		}
		next.ServeHTTP(w, r)
	})
}

type kernelCapability struct {
	Enabled   bool `json:"enabled"`
	Available bool `json:"available"`
	Allowed   bool `json:"allowed"`
	Interval  int  `json:"intervalSeconds"`
}
type leg struct {
	Src     netip.AddrPort `json:"src"`
	Dst     netip.AddrPort `json:"dst"`
	Bytes   *uint64        `json:"bytes,string"`
	Packets *uint64        `json:"packets,string"`
	Rate    *float64       `json:"bytesPerSecond"`
}
type flow struct {
	Original leg    `json:"original"`
	Reply    leg    `json:"reply"`
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Zone     uint16 `json:"zone"`
	DNAT     bool   `json:"dnat"`
	SNAT     bool   `json:"snat"`
}
type kernelSnapshot struct {
	Rows      []flow `json:"rows"`
	Truncated bool   `json:"truncated"`
	at        time.Time
}

func parseFlow(line string) (flow, bool) {
	f := strings.Fields(line)
	var row flow
	if len(f) < 13 || (f[0] != "ipv4" && f[0] != "ipv6") || (f[2] != "tcp" && f[2] != "udp") {
		return row, false
	}
	row.Protocol = f[2]
	i := 5
	if row.Protocol == "tcp" {
		if strings.ContainsAny(f[i], "=[") {
			return row, false
		}
		row.State = f[i]
		i++
	}
	legs := []*leg{&row.Original, &row.Reply}
	idx := -1
	var seen map[string]bool
	zoneSeen := false
	for _, field := range f[i:] {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		if key == "zone" {
			n, err := strconv.ParseUint(value, 10, 16)
			if zoneSeen || err != nil {
				return row, false
			}
			zoneSeen = true
			row.Zone = uint16(n)
			continue
		}
		if key == "src" {
			idx++
			seen = make(map[string]bool)
		}
		if idx < 0 {
			continue
		}
		if idx > 1 || seen[key] {
			return row, false
		}
		seen[key] = true
		l := legs[idx]
		switch key {
		case "src", "dst":
			addr, err := netip.ParseAddr(value)
			if err != nil || addr.Zone() != "" || addr.Is4() != (f[0] == "ipv4") {
				return row, false
			}
			if key == "src" {
				l.Src = netip.AddrPortFrom(addr, 0)
			} else {
				l.Dst = netip.AddrPortFrom(addr, 0)
			}
		case "sport", "dport":
			n, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return row, false
			}
			if key == "sport" {
				l.Src = netip.AddrPortFrom(l.Src.Addr(), uint16(n))
			} else {
				l.Dst = netip.AddrPortFrom(l.Dst.Addr(), uint16(n))
			}
		case "bytes", "packets":
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return row, false
			}
			if key == "bytes" {
				l.Bytes = &n
			} else {
				l.Packets = &n
			}
		}
	}
	for _, l := range legs {
		if !l.Src.IsValid() || !l.Dst.IsValid() || l.Src.Port() == 0 || l.Dst.Port() == 0 {
			return row, false
		}
	}
	row.DNAT = row.Original.Dst != row.Reply.Src
	row.SNAT = row.Original.Src != row.Reply.Dst
	return row, true
}
func rate(now, old *uint64, seconds float64) *float64 {
	if now == nil || old == nil || *now < *old || seconds <= 0 {
		return nil
	}
	v := float64(*now-*old) / seconds
	return &v
}
func readKernel(ctx context.Context, r io.Reader, prev *kernelSnapshot, at time.Time) *kernelSnapshot {
	s := &kernelSnapshot{Rows: []flow{}, at: at}
	type identity struct {
		protocol  string
		zone      uint16
		endpoints [4]netip.AddrPort
	}
	key := func(f flow) identity {
		return identity{f.Protocol, f.Zone, [4]netip.AddrPort{f.Original.Src, f.Original.Dst, f.Reply.Src, f.Reply.Dst}}
	}
	prior := map[identity]flow{}
	if prev != nil {
		for _, f := range prev.Rows {
			prior[key(f)] = f
		}
	}
	scanner := bufio.NewScanner(r)
	for lines := 0; scanner.Scan(); lines++ {
		if ctx.Err() != nil {
			return nil
		}
		if lines >= 8192 || len(s.Rows) >= 512 {
			s.Truncated = true
			break
		}
		f, ok := parseFlow(scanner.Text())
		if !ok {
			continue
		}
		if old, found := prior[key(f)]; found {
			seconds := at.Sub(prev.at).Seconds()
			f.Original.Rate = rate(f.Original.Bytes, old.Original.Bytes, seconds)
			f.Reply.Rate = rate(f.Reply.Bytes, old.Reply.Bytes, seconds)
		}
		s.Rows = append(s.Rows, f)
	}
	if scanner.Err() != nil {
		return nil
	}
	return s
}
func (m *Manager) sampleKernel() {
	defer close(m.done)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-timer.C:
			var s *kernelSnapshot
			if file, err := os.Open("/proc/net/nf_conntrack"); err == nil {
				s = readKernel(m.ctx, file, m.snapshot.Load(), time.Now())
				file.Close()
			}
			m.snapshot.Store(s)
			timer.Reset(m.interval)
		}
	}
}
