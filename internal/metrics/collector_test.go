package metrics

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestParseProcStat16CoresAndGuestExclusion(t *testing.T) {
	c := NewCollector(nil)

	// Build baseline 16-core /proc/stat snapshot (including non-zero guest fields 9 & 10)
	var sb1, sb2 strings.Builder
	// Aggregate cpu: baseline user=1000, nice=0, sys=200, idle=8800, iowait=0, irq=0, softirq=0, steal=0, guest=500, guest_nice=100
	sb1.WriteString("cpu  1000 0 200 8800 0 0 0 0 500 100\n")
	// Next tick (+1000 total real ticks: +200 user, +50 sys, +650 idle, +50 iowait, +50 steal; guest jumps by 400 which must NOT double count)
	sb2.WriteString("cpu  1200 0 250 9450 50 0 0 50 900 100\n")

	for i := 0; i < 16; i++ {
		sb1.WriteString(fmt.Sprintf("cpu%d 100 0 20 880 0 0 0 0 0 0\n", i))
		// Core i has (i*5)%100 user load out of 100 ticks
		busy := (i + 1) * 5
		idle := 100 - busy
		sb2.WriteString(fmt.Sprintf("cpu%d %d 0 20 %d 0 0 0 0 0 0\n", i, 100+busy, 880+idle))
	}

	// First pass sets baseline
	_, cores1 := c.parseProcStat([]byte(sb1.String()), true, 16)
	if len(cores1) != 16 {
		t.Fatalf("expected 16 cores on baseline, got %d", len(cores1))
	}

	// Second pass computes exact deltas
	stats, cores2 := c.parseProcStat([]byte(sb2.String()), true, 16)
	if len(cores2) != 16 {
		t.Fatalf("expected 16 cores, got %d", len(cores2))
	}

	// Real delta total = 200(user)+50(sys)+650(idle)+50(iowait)+50(steal) = 1000
	// Idle+IOWait = 700 -> busy = 300/1000 = 30.0%
	assertAlmostEqual(t, "totalPct", stats.totalPct, 30.0, 0.1)
	assertAlmostEqual(t, "userPct", stats.userPct, 20.0, 0.1)
	assertAlmostEqual(t, "systemPct", stats.systemPct, 5.0, 0.1)
	assertAlmostEqual(t, "iowaitPct", stats.iowaitPct, 5.0, 0.1)
	assertAlmostEqual(t, "stealPct", stats.stealPct, 5.0, 0.1)

	// Verify numeric sorting cpu0..cpu15 and reservation on last core
	for i, core := range cores2 {
		if core.ID != i {
			t.Fatalf("core[%d] expected ID %d, got %d", i, i, core.ID)
		}
		wantPct := float64((i + 1) * 5)
		assertAlmostEqual(t, core.Name, core.Percent, wantPct, 0.1)
		if i == 15 && !core.IsReserved {
			t.Fatalf("expected last core (15) to be marked reserved")
		}
		if i < 15 && core.IsReserved {
			t.Fatalf("expected core %d not to be reserved", i)
		}
	}
}

func TestParseSelfProcStatAndLoadAvg(t *testing.T) {
	ticks, ok := parseSelfProcStat("1234 (syslog-app (v2)) S 1 1 1 0 -1 4194304 100 0 0 0 420 80 0 0 20 0 10 0 12345")
	if !ok || ticks != 500 {
		t.Fatalf("expected ok=true, ticks=500; got ok=%v, ticks=%d", ok, ticks)
	}

	l1, l5, l15 := parseLoadAvg("2.45 1.80 1.25 3/412 9876\n")
	assertAlmostEqual(t, "load1", l1, 2.45, 0.001)
	assertAlmostEqual(t, "load5", l5, 1.80, 0.001)
	assertAlmostEqual(t, "load15", l15, 1.25, 0.001)
}

func assertAlmostEqual(t *testing.T, name string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Errorf("%s: got %.3f, want %.3f (±%.3f)", name, got, want, tol)
	}
}
