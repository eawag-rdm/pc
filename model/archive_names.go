package model

// ArchiveNameCollector carries the member list one archive walk saw, so the
// member-name checks can run on it instead of decompressing the archive a
// second time. An under-cap .tar.gz is otherwise unpacked twice: once to list
// its members, once to scan their content.
//
// No locking: exactly one walk fills a collector, and BeginFill enforces it.
// Nothing here is safe to call from a second goroutine.
type ArchiveNameCollector struct {
	names     []File
	max       int
	claimed   bool
	finished  bool
	truncated bool
	refused   bool
}

// NewArchiveNameCollector returns a collector that keeps at most max member
// names; see Note for what max counts.
func NewArchiveNameCollector(max int) *ArchiveNameCollector {
	return &ArchiveNameCollector{max: max}
}

// BeginFill claims the single fill. The first caller gets true and owns the
// collector; every later caller gets false and marks the collector refused, so
// the list never counts as complete: dispatch then checks the names the first
// walk collected with a note that the rest were not, or lists the archive
// itself when there are none. Dispatch hands a collector to a single filler in
// the first place, so this is the backstop rather than the mechanism.
func (c *ArchiveNameCollector) BeginFill() bool {
	if c.claimed {
		c.refused = true
		return false
	}
	c.claimed = true
	return true
}

// Note records one member HEADER, called once per header the walk sees -
// directories and zero-size members included, because that is what the name
// checks see too.
//
// The first max headers are kept and every later one only marks the list
// truncated: a crafted ~4.7 MB tar.gz holds ~3.9M zero-size members within the
// unpack limit, so the collector's memory is bounded by max, never by the
// archive.
func (c *ArchiveNameCollector) Note(f File) {
	if len(c.names) >= c.max {
		c.truncated = true
		return
	}
	if c.names == nil {
		// Sized for the common archive rather than for the cap: growing from nil
		// costs a copy per doubling, sizing to a millions-wide cap costs the
		// whole array up front.
		c.names = make([]File, 0, min(c.max, 64))
	}
	c.names = append(c.names, f)
}

// Finish marks the walk as having reached a clean end of archive. A walk that
// stopped anywhere else (unpack limit, member cap, context cancellation, read
// error) simply never calls it, so what it collected stays partial.
func (c *ArchiveNameCollector) Finish() {
	c.finished = true
}

// Truncated reports whether the walk saw more than max member headers; the
// names Result returns are then the first max.
func (c *ArchiveNameCollector) Truncated() bool {
	return c.truncated
}

// Result returns the collected members and whether they are the archive's
// complete member list. ok only when a fill finished and was neither truncated
// nor refused; on a false ok the names are those the walk saw before it
// stopped, in archive order and at most max of them (see Truncated), and a
// caller that checks them must say that the rest were not.
func (c *ArchiveNameCollector) Result() ([]File, bool) {
	return c.names, c.finished && !c.truncated && !c.refused
}
