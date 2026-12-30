package wire

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestChromiumWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newChromiumSession([]Setting{{ID: 4, Val: 6291456}})
		if got := s.credit(0, 15663105); got != 15663105 {
			t.Fatalf("first connection update %d", got)
		}
		s.open(1, 219, true)
		for range 3145728 / 4096 {
			if got := s.credit(1, 4096); got != 0 {
				t.Fatalf("sent %d with only half the window owed", got)
			}
		}
		if got := s.credit(1, 1); got != 3145729 {
			t.Errorf("past half: got %d, want 3145729", got)
		}
		if got := s.credit(1, 6); got != 0 {
			t.Errorf("sent %d at once", got)
		}
		time.Sleep(chromiumWindowAfter)
		if got := s.credit(1, 4); got != 10 {
			t.Errorf("after a pause: got %d, want 10", got)
		}
		s.received(0, 1, 1)
		if got := s.credit(1, 6291456); got != 0 {
			t.Errorf("sent %d on a finished stream", got)
		}
	})
}

func TestChromiumPing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newChromiumSession(nil)
		open := func(id uint32, want uint64) {
			t.Helper()
			if _, got := s.open(id, 219, true); got != want {
				t.Errorf("stream %d: ping %d, want %d", id, got, want)
			}
		}
		open(1, 0)
		time.Sleep(chromiumPingAfter + time.Second)
		open(3, 1)
		open(5, 0) // one at a time
		s.read()
		s.received(6, 1, 0)
		open(7, 0)
		time.Sleep(chromiumPingAfter + time.Second)
		open(9, 2)
	})
}
