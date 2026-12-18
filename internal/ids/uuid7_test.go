package ids

import (
	"sync"
	"testing"
	"time"
)

func TestFormatAndVersion(t *testing.T) {
	id := New()
	if !IsV7(id) {
		t.Fatalf("not v7: %s", id)
	}
	if len(id) != 36 {
		t.Fatalf("bad length %d", len(id))
	}
	ts, err := Time(id)
	if err != nil || time.Since(ts) > time.Minute || time.Until(ts) > time.Second {
		t.Fatalf("embedded time wrong: %v %v", ts, err)
	}
}

func TestMonotonicSameMillisecond(t *testing.T) {
	now := time.Now()
	prev := NewAt(now)
	for i := 0; i < 10000; i++ {
		id := NewAt(now)
		if id <= prev {
			t.Fatalf("not increasing: %s <= %s", id, prev)
		}
		if !IsV7(id) {
			t.Fatalf("invalid: %s", id)
		}
		prev = id
	}
}

func TestMonotonicClockGoesBackwards(t *testing.T) {
	a := NewAt(time.Now().Add(time.Hour))
	b := NewAt(time.Now())
	if b <= a {
		t.Fatalf("clock regression produced non-increasing id")
	}
}

func TestConcurrentUnique(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]string, 2000)
			for i := range local {
				local[i] = New()
			}
			mu.Lock()
			for _, id := range local {
				if seen[id] {
					t.Errorf("duplicate %s", id)
				}
				seen[id] = true
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
}

func TestParseRejects(t *testing.T) {
	bad := []string{"", "019b7d50-2a11-7b91-9b6a-1c6d4d5f8a2", "019B7D50-2A11-7B91-9B6A-1C6D4D5F8A20", "019b7d502a117b919b6a1c6d4d5f8a20xxxx", "zzzzzzzz-2a11-7b91-9b6a-1c6d4d5f8a20"}
	for _, s := range bad {
		if IsUUID(s) {
			t.Errorf("accepted %q", s)
		}
	}
	if !IsV7("019b7d50-2a11-7b91-9b6a-1c6d4d5f8a20") {
		t.Error("spec example rejected")
	}
	if IsV7("019b7d50-2a11-4b91-9b6a-1c6d4d5f8a20") {
		t.Error("v4 accepted as v7")
	}
}
