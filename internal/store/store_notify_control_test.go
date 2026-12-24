package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateUTF8BytesPreservesValidUTF8Boundary(t *testing.T) {
	// 255 ASCII bytes + a 4-byte rune straddling byte 256.
	s := strings.Repeat("a", maxPausedReasonLen-1) + "🚨trailing"
	got := truncateUTF8Bytes(s, maxPausedReasonLen)
	if len(got) > maxPausedReasonLen {
		t.Errorf("len(got) = %d, want <= %d", len(got), maxPausedReasonLen)
	}
	if !utf8.ValidString(got) {
		t.Errorf("truncateUTF8Bytes produced invalid UTF-8: %q", got)
	}
	if got != strings.Repeat("a", maxPausedReasonLen-1) {
		t.Errorf("got len=%d, want %d bytes before multi-byte rune", len(got), maxPausedReasonLen-1)
	}
}

func TestNotificationQueueControlMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG
	ctx := context.Background()

	if _, err := p.PauseNotificationQueue(ctx, "incident"); !errors.Is(err, ErrDisabled) {
		t.Errorf("PauseNotificationQueue() err = %v, want ErrDisabled", err)
	}
	if _, err := p.ResumeNotificationQueue(ctx); !errors.Is(err, ErrDisabled) {
		t.Errorf("ResumeNotificationQueue() err = %v, want ErrDisabled", err)
	}
	if _, err := p.NotificationQueueControlStatus(ctx); !errors.Is(err, ErrDisabled) {
		t.Errorf("NotificationQueueControlStatus() err = %v, want ErrDisabled", err)
	}
}

func TestNotificationQueueControlNeverModifiesRetrySchedules(t *testing.T) {
	for name, sql := range map[string]string{
		"pauseNotificationQueueSQL":         pauseNotificationQueueSQL,
		"resumeNotificationQueueSQL":        resumeNotificationQueueSQL,
		"notificationQueueControlStatusSQL": notificationQueueControlStatusSQL,
	} {
		if strings.Contains(sql, "not_before") {
			t.Errorf("%s touches not_before: pause/resume must never alter row retry schedules:\n%s", name, sql)
		}
		if strings.Contains(sql, "UPDATE notification_queue") {
			t.Errorf("%s mutates notification_queue directly: pause/resume must operate on notification_queue_control:\n%s", name, sql)
		}
	}
}
