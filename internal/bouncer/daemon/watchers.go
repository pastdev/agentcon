package daemon

import (
	"regexp"
	"sync"
	"time"

	"github.com/pastdev/agentcon/pkg/bouncer/mgmt"
)

// WatcherLease is how long a watcher counts as present after its last
// poll.
const WatcherLease = mgmt.WatcherLease

// validWatcherID limits a watcher id to a short token, since it names a
// map key and shows up in logs.
var validWatcherID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// watchers tracks who can show prompts right now: leases refreshed by
// polling clients, and the daemon's own terminal prompter while it runs.
// It lives in memory, so a restart starts with none.
type watchers struct {
	mu     sync.Mutex
	now    func() time.Time
	leases map[string]time.Time
	local  int
}

func newWatchers() *watchers {
	return &watchers{now: time.Now, leases: map[string]time.Time{}}
}

// touch registers id, or extends its lease.
func (w *watchers) touch(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	w.sweepLocked(now)
	w.leases[id] = now.Add(WatcherLease)
}

// release ends id's lease at once.
func (w *watchers) release(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.leases, id)
}

// addLocal counts an in-process prompter as a watcher until the returned
// func is called.
func (w *watchers) addLocal() func() {
	w.mu.Lock()
	w.local++
	w.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			w.mu.Lock()
			w.local--
			w.mu.Unlock()
		})
	}
}

// count returns the live leases plus in-process prompters.
func (w *watchers) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sweepLocked(w.now())
	return len(w.leases) + w.local
}

// present reports whether anyone can show a prompt now.
func (w *watchers) present() bool { return w.count() > 0 }

// sweepLocked drops expired leases. Caller holds mu.
func (w *watchers) sweepLocked(now time.Time) {
	for id, exp := range w.leases {
		if !now.Before(exp) {
			delete(w.leases, id)
		}
	}
}
