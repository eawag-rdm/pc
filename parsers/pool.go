package parsers

import (
	"context"
	"errors"
	"math"
	"slices"
	"sync"

	"github.com/eawag-rdm/pc/parsers/pdf"
)

// errExceedsPool refuses at once a reservation larger than the whole pool.
var errExceedsPool = errors.New("reservation exceeds the memory pool")

// MemoryPool bounds the file content held at once in one run; waiters are
// served first in, first out, so a large request is not starved.
type MemoryPool struct {
	capacity int64
	lane     chan struct{} // one token: held by a reservation from its first byte until it grows
	mu       sync.Mutex
	used     int64
	waiters  []*poolWaiter // FIFO; the head is served first
}

type poolWaiter struct {
	n     int64
	ready chan struct{} // closed when granted
}

// Reservation is bytes held in a MemoryPool until Release.
type Reservation struct {
	pool *MemoryPool
	n    int64
}

// NewMemoryPool returns a pool of capacity bytes.
func NewMemoryPool(capacity int64) *MemoryPool {
	return &MemoryPool{capacity: capacity, lane: make(chan struct{}, 1)}
}

// Capacity is the pool's size in bytes; a nil pool has no bound.
func (p *MemoryPool) Capacity() int64 {
	if p == nil {
		return math.MaxInt64
	}
	return p.capacity
}

// Used is the bytes reserved now; tests assert 0 at the end of a run.
func (p *MemoryPool) Used() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.used
}

// Reserve waits until n bytes are free: errExceedsPool at once when n >
// capacity, ctx.Err() when ctx ends first. A nil pool grants everything.
func (p *MemoryPool) Reserve(ctx context.Context, n int64) (Reservation, error) {
	if p == nil || n <= 0 {
		return Reservation{}, nil
	}
	if n > p.capacity {
		return Reservation{}, errExceedsPool
	}
	if r, ok := p.tryReserve(n); ok {
		return r, nil
	}
	w := &poolWaiter{n: n, ready: make(chan struct{})}
	p.mu.Lock()
	p.waiters = append(p.waiters, w)
	p.grantLocked() // bytes freed since tryReserve
	p.mu.Unlock()
	if err := p.wait(ctx, w); err != nil {
		return Reservation{}, err
	}
	return Reservation{pool: p, n: n}, nil
}

// tryReserve takes n bytes only when they are free now and nobody waits.
func (p *MemoryPool) tryReserve(n int64) (Reservation, bool) {
	if p == nil || n <= 0 {
		return Reservation{}, true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.waiters) > 0 || p.used+n > p.capacity {
		return Reservation{}, false
	}
	p.used += n
	return Reservation{pool: p, n: n}, true
}

// wait blocks until w, already queued, is granted; cancelled, it gives back
// what it was granted or leaves the queue.
func (p *MemoryPool) wait(ctx context.Context, w *poolWaiter) error {
	pdf.RetireIdle() // an idle PDF worker holds memory the pool does not count
	select {
	case <-w.ready:
		return nil
	case <-ctx.Done():
		p.mu.Lock()
		select {
		case <-w.ready: // granted while cancelling: give it back
			p.used -= w.n
		default:
			p.waiters = slices.DeleteFunc(p.waiters, func(x *poolWaiter) bool { return x == w })
		}
		p.grantLocked() // freed bytes, or a new head
		p.mu.Unlock()
		return ctx.Err()
	}
}

// enterLane takes the pool's one lane token, for a reservation that grows once
// it knows its size; nothing else waits for memory while holding pool memory.
func (p *MemoryPool) enterLane(ctx context.Context) error {
	if p == nil {
		return nil
	}
	select {
	case p.lane <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// leaveLane gives the lane token back.
func (p *MemoryPool) leaveLane() {
	if p != nil {
		<-p.lane
	}
}

// Release gives the bytes back. The zero Reservation is a no-op.
func (r Reservation) Release() {
	if r.pool == nil {
		return
	}
	r.pool.mu.Lock()
	r.pool.used -= r.n
	r.pool.grantLocked()
	r.pool.mu.Unlock()
}

// shrink lowers the bytes held to n and gives the rest back; it never grows.
func (r *Reservation) shrink(n int64) {
	if r.pool == nil || n >= r.n {
		return
	}
	r.pool.mu.Lock()
	r.pool.used -= r.n - n
	r.n = n
	r.pool.grantLocked()
	r.pool.mu.Unlock()
}

// grow adds n bytes, waiting at the head of the queue: errExceedsPool at once
// when the total would pass the capacity. Only the lane holder grows.
func (r *Reservation) grow(ctx context.Context, n int64) error {
	p := r.pool
	if p == nil || n <= 0 {
		return nil
	}
	if n > p.capacity-r.n {
		return errExceedsPool
	}
	w := &poolWaiter{n: n, ready: make(chan struct{})}
	p.mu.Lock()
	p.waiters = slices.Insert(p.waiters, 0, w)
	p.grantLocked()
	p.mu.Unlock()
	select {
	case <-w.ready:
	default:
		if err := p.wait(ctx, w); err != nil {
			return err
		}
	}
	r.n += n
	return nil
}

// grantLocked serves waiters from the head while they fit.
func (p *MemoryPool) grantLocked() {
	for len(p.waiters) > 0 {
		w := p.waiters[0]
		if p.used+w.n > p.capacity {
			return
		}
		p.used += w.n
		p.waiters[0] = nil
		p.waiters = p.waiters[1:]
		close(w.ready)
	}
}
