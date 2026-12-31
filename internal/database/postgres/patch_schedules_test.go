package postgres

import (
	"testing"
	"time"
)

func TestComputeNextScheduleRun(t *testing.T) {
	// Wednesday, 2026-05-06 10:00:00 UTC
	now := time.Date(2026, time.May, 6, 10, 0, 0, 0, time.UTC)

	// Daily at 03:00 UTC -> already passed today, should schedule tomorrow 03:00 UTC
	dailyPast := ComputeNextScheduleRun(now, "daily", 3, 0)
	wantDailyPast := time.Date(2026, time.May, 7, 3, 0, 0, 0, time.UTC)
	if !dailyPast.Equal(wantDailyPast) {
		t.Errorf("daily past: got %v, want %v", dailyPast, wantDailyPast)
	}

	// Daily at 14:00 UTC -> later today
	dailyFuture := ComputeNextScheduleRun(now, "daily", 14, 0)
	wantDailyFuture := time.Date(2026, time.May, 6, 14, 0, 0, 0, time.UTC)
	if !dailyFuture.Equal(wantDailyFuture) {
		t.Errorf("daily future: got %v, want %v", dailyFuture, wantDailyFuture)
	}

	// Weekly on Sunday (0) at 02:00 UTC -> 2026-05-10 02:00 UTC
	weekly := ComputeNextScheduleRun(now, "weekly", 2, 0)
	wantWeekly := time.Date(2026, time.May, 10, 2, 0, 0, 0, time.UTC)
	if !weekly.Equal(wantWeekly) {
		t.Errorf("weekly: got %v, want %v", weekly, wantWeekly)
	}

	// Monthly at 04:00 UTC -> May 1 already passed -> June 1 04:00 UTC
	monthly := ComputeNextScheduleRun(now, "monthly", 4, 0)
	wantMonthly := time.Date(2026, time.June, 1, 4, 0, 0, 0, time.UTC)
	if !monthly.Equal(wantMonthly) {
		t.Errorf("monthly: got %v, want %v", monthly, wantMonthly)
	}

	// Patch Tuesday (+1 day buffer): May 2026 starts on Friday -> 1st Tue is May 5, 2nd Tue is May 12, +1 day = Wed May 13
	pt := ComputeNextScheduleRun(now, "patch_tuesday", 3, 0)
	wantPT := time.Date(2026, time.May, 13, 3, 0, 0, 0, time.UTC)
	if !pt.Equal(wantPT) {
		t.Errorf("patch_tuesday: got %v, want %v", pt, wantPT)
	}

	// After May 13 -> rolls over to June 2026 (June 1 is Mon -> 1st Tue June 2, 2nd Tue June 9, +1 day = Wed June 10)
	afterPT := time.Date(2026, time.May, 14, 0, 0, 0, 0, time.UTC)
	ptNext := ComputeNextScheduleRun(afterPT, "patch_tuesday", 3, 0)
	wantPTNext := time.Date(2026, time.June, 10, 3, 0, 0, 0, time.UTC)
	if !ptNext.Equal(wantPTNext) {
		t.Errorf("patch_tuesday rollover: got %v, want %v", ptNext, wantPTNext)
	}
}
