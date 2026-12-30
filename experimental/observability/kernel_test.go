package observability

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestKernel(t *testing.T) {
	line := "ipv4 2 tcp 6 3598 ESTABLISHED src=192.0.2.1 dst=198.51.100.2 sport=30725 dport=12011 packets=1602 bytes=709257 src=203.0.113.3 dst=192.0.2.1 sport=12011 dport=30725 packets=2125 bytes=514336 [ASSURED] mark=327680 zone=0 use=2"
	ctx := context.Background()
	now := time.Now()
	first := readKernel(ctx, strings.NewReader(line), nil, now)
	require.Len(t, first.Rows, 1)
	require.True(t, first.Rows[0].DNAT)
	require.False(t, first.Rows[0].SNAT)
	next := readKernel(ctx, strings.NewReader(strings.Replace(line, "709257", "709267", 1)), first, now.Add(2*time.Second))
	require.Equal(t, 5., *next.Rows[0].Original.Rate)
	require.Zero(t, *next.Rows[0].Reply.Rate)
	require.Nil(t, rate(first.Rows[0].Original.Bytes, next.Rows[0].Original.Bytes, 1))
	udp, ok := parseFlow("ipv6 10 udp 17 15 src=2001:db8::1 dst=2001:db8::2 sport=1 dport=2 src=2001:db8::2 dst=2001:db8::3 sport=2 dport=1")
	require.True(t, ok)
	require.True(t, udp.SNAT)
	require.Nil(t, udp.Reply.Bytes)
	for _, bad := range []string{"", strings.Replace(line, "30725", "99999", 1), line + " zone=1", strings.Replace(line, "709257", "bad", 1)} {
		_, ok = parseFlow(bad)
		require.False(t, ok)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	require.Nil(t, readKernel(cancelCtx, strings.NewReader(line), nil, now))
	m := &Manager{interval: 5 * time.Second, exposeSensitive: true}
	m.snapshot.Store(first)
	h := Management(&httpHandler{manager: m}, "fixture")
	req := httptest.NewRequest("GET", "/observability/v1/kernel", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, 403, w.Code)
	req.Header.Set("Authorization", "Bearer fixture")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, 200, w.Code)
	fixture, err := os.ReadFile("testdata/kernel.json")
	require.NoError(t, err)
	require.JSONEq(t, string(fixture), w.Body.String())
}
