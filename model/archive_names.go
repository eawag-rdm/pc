package model

// ArchiveNameCollector carries the member list one archive walk saw, so the
// member-name checks can run on it instead of decompressing the archive a
// second time.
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

// BeginFill claims the single fill.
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
// nor refused.
func (c *ArchiveNameCollector) Result() ([]File, bool) {
	return c.names, c.finished && !c.truncated && !c.refused
}
