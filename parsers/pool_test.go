package parsers

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemoryPoolRefusesOversize(t *testing.T) {
	p := NewMemoryPool(10)
	if _, err := p.Reserve(t.Context(), 11); !errors.Is(err, errExceedsPool) {
		t.Fatalf("Reserve(11) on 10 = %v, want errExceedsPool", err)
	}
	if _, err := p.Reserve(t.Context(), 10); err != nil {
		t.Fatalf("Reserve(10) on 10 = %v", err)
	}
}

// TestMemoryPoolBound: 16 goroutines of random sizes never hold more than
// the capacity together.
func TestMemoryPoolBound(t *testing.T) {
	const capacity = 100
	p := NewMemoryPool(capacity)
	var held atomic.Int64
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 200 {
				n := rand.Int64N(capacity) + 1
				r, _ := p.Reserve(context.Background(), n)
				if h := held.Add(n); h > capacity {
					t.Errorf("held %d > capacity", h)
				}
				held.Add(-n)
				r.Release()
			}
		})
	}
	wg.Wait()
}

// TestMemoryPoolFIFO: with an 8 waiting, a 3 that would fit beside the held
// 5 still queues behind it.
func TestMemoryPoolFIFO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewMemoryPool(10)
		first, _ := p.Reserve(t.Context(), 5)
		done := make(chan struct{})
		for _, n := range []int64{8, 3} {
			go func() { r, _ := p.Reserve(t.Context(), n); <-done; r.Release() }()
			synctest.Wait()
		}
		if p.Used() != 5 {
			t.Fatalf("Used = %d with an 8 waiting, want 5: the 3 overtook it", p.Used())
		}
		close(done)
		first.Release()
	})
}

// TestMemoryPoolCancelWhileWaiting: a cancelled head waiter lets the next one
// in, also when it is granted as it is cancelled (it gives the bytes back).
func TestMemoryPoolCancelWhileWaiting(t *testing.T) {
	for i := range 500 {
		synctest.Test(t, func(t *testing.T) {
			p := NewMemoryPool(10)
			first, _ := p.Reserve(t.Context(), 6)
			ctx, cancel := context.WithCancel(t.Context())
			go func() {
				if r, err := p.Reserve(ctx, 10); err == nil {
					r.Release()
				} else if !errors.Is(err, context.Canceled) {
					t.Errorf("err = %v, want Canceled", err)
				}
			}()
			synctest.Wait()
			next := make(chan Reservation)
			go func() { r, _ := p.Reserve(t.Context(), 4); next <- r }()
			synctest.Wait()
			cancel()
			if i%2 == 0 {
				first.Release() // grants the 10 as it is cancelled
			}
			(<-next).Release()
			if i%2 == 1 {
				first.Release()
			}
			synctest.Wait()
			if p.Used() != 0 {
				t.Fatalf("Used = %d, want 0", p.Used())
			}
		})
	}
}

func TestTwoDocxWalksFinishInAPoolForOneDocx(t *testing.T) {
	body := testkit.DOCXBody(`<w:p><w:r><w:t>` + strings.Repeat("pw ", 5000) + `</w:t></w:r></w:p>`)
	doc := testkit.Zip(t, testkit.Member{testkit.DOCXDocument, body})
	held := int64(len(doc)) + 16*config.ZipIndexEntry // the member and the zip's file list
	need := held + 3*int64(len(body))
	require.LessOrEqual(t, 2*held, need)
	var members []testkit.Member
	for i := range 16 {
		members = append(members, testkit.Member{fmt.Sprintf("d%d.docx", i), string(doc)})
	}
	pool := NewMemoryPool(need)
	start, done := make(chan struct{}), make(chan int)
	for range 2 {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), members...)
		go func() {
			<-start
			n := 0
			WalkArchive(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: testMemberLimits, Pool: pool}, func(Member) bool { n++; return true })
			done <- n
		}()
	}
	close(start)
	for range 2 {
		select {
		case n := <-done:
			assert.Equal(t, len(members), n)
		case <-time.After(10 * time.Second):
			t.Fatal("the walks are stuck")
		}
	}
	assert.Zero(t, pool.Used())
}
