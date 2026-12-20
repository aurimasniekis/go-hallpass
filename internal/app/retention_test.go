package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/recording"
)

type fakeRetention struct {
	calls         []string
	rescheduleErr error
}

func (f *fakeRetention) RescheduleRetention(context.Context, recording.Retention) (*recording.RescheduleResult, error) {
	f.calls = append(f.calls, "reschedule")
	return &recording.RescheduleResult{}, f.rescheduleErr
}

func (f *fakeRetention) ApplyRetention(context.Context, func(string) time.Duration) (int, error) {
	f.calls = append(f.calls, "apply")
	return 0, nil
}

func TestRetentionTasksRescheduleBeforeDeletion(t *testing.T) {
	f := &fakeRetention{}
	reschedule, run := retentionTasks(f, recording.Retention{Default: time.Hour})
	if err := reschedule(context.Background()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := run(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"reschedule", "apply", "apply"}
	if len(f.calls) != len(want) {
		t.Fatalf("calls = %v, want %v (reschedule once, before any deletion)", f.calls, want)
	}
	for i := range want {
		if f.calls[i] != want[i] {
			t.Fatalf("calls = %v, want %v", f.calls, want)
		}
	}
}

func TestRetentionTasksNoDeletionWhileRescheduleFails(t *testing.T) {
	f := &fakeRetention{rescheduleErr: errors.New("boom")}
	_, run := retentionTasks(f, recording.Retention{Default: time.Hour})
	for range 2 {
		if err := run(context.Background()); err == nil {
			t.Fatal("run succeeded although rescheduling failed")
		}
	}
	for _, c := range f.calls {
		if c == "apply" {
			t.Fatalf("ApplyRetention ran while rescheduling failed: %v", f.calls)
		}
	}
	f.rescheduleErr = nil
	if err := run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.calls[len(f.calls)-1] != "apply" {
		t.Fatalf("deletion did not resume after rescheduling succeeded: %v", f.calls)
	}
}
