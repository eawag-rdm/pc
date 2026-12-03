package model

// MemberList carries the member list one archive walk saw, so the
// member-name checks can run on it instead of decompressing the archive a
// second time.
type MemberList struct {
	names     []File
	max       int
	claimed   bool
	finished  bool
	truncated bool
	refused   bool
	failed    bool
}

// NewMemberList returns a collector that keeps at most max member
// names; see Note for what max counts.
func NewMemberList(max int) *MemberList {
	return &MemberList{max: max}
}

// BeginFill claims the single fill.
func (c *MemberList) BeginFill() bool {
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
func (c *MemberList) Note(f File) {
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
func (c *MemberList) Finish() {
	c.finished = true
}

// Fail marks a walk that stopped on a read failure, not at a limit.
func (c *MemberList) Fail() {
	c.failed = true
}

// Failed reports whether the walk stopped on a read failure.
func (c *MemberList) Failed() bool {
	return c.failed
}

// Truncated reports whether the walk saw more than max member headers; the
// names Result returns are then the first max.
func (c *MemberList) Truncated() bool {
	return c.truncated
}

// Result returns the collected members and whether they are the archive's
// complete member list. ok only when a fill finished and was neither truncated
// nor refused.
func (c *MemberList) Result() ([]File, bool) {
	return c.names, c.finished && !c.truncated && !c.refused
}
