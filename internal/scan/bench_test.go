package scan

import (
	"context"
	"os"
	"testing"
	"time"
)

// Set SCAN_BENCH to a folder to compare worker counts.
func TestWorkerCounts(t *testing.T) {
	root := os.Getenv("SCAN_BENCH")
	if root == "" {
		t.Skip("SCAN_BENCH not set")
	}
	old := workers
	defer func() { workers = old }()
	for _, n := range []int{16, 4, 8, 16, 32, 64} {
		workers = n
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		p := &Progress{}
		s := time.Now()
		_, err := Run(ctx, root, p)
		cancel()
		t.Logf("%2d workers: %6.0f folders/s, %v, err %v", n, float64(p.Dirs.Load())/time.Since(s).Seconds(), time.Since(s).Round(time.Millisecond), err)
	}
}
