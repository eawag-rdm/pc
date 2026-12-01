package checks

import (
	"context"
	"fmt"
	"math/bits"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// Scope names one of the four dispatch phases. Three of them are not
// interchangeable: the name checks run BOTH over collected files and over
// archive file lists, archive content is a third phase and the repository a
// fourth.
type Scope uint8

const (
	ScopeFile            Scope = iota // a collected file
	ScopeArchiveFileList              // one entry of an archive's member-name list
	ScopeArchiveMember                // the content of an archive's members
	ScopeRepository                   // the whole collected file set
	numScopes
)

var scopeNames = [numScopes]string{"file", "archive-file-list", "archive-member", "repository"}

func (s Scope) String() string {
	if s < numScopes {
		return scopeNames[s]
	}
	return fmt.Sprintf("scope(%d)", uint8(s))
}

// parseScope maps a declared scope name onto its Scope.
func parseScope(name string) (Scope, error) {
	for i, known := range scopeNames {
		if known == name {
			return Scope(i), nil
		}
	}
	return 0, fmt.Errorf("unknown scope %q (want one of %s)", name, strings.Join(scopeNames[:], ", "))
}

// ScopeSet is the set of scopes a check may serve. A rule may name a subset,
// defaulting to the CheckType's.
type ScopeSet uint8

// ScopesOf builds the set of the given scopes. It is exported so a CheckType
// literal built outside this package (the dispatch tests) can declare its
// scopes.
func ScopesOf(list ...Scope) ScopeSet {
	var set ScopeSet
	for _, s := range list {
		set |= 1 << s
	}
	return set
}

// has reports whether the set contains scope.
func (s ScopeSet) has(scope Scope) bool { return s&(1<<scope) != 0 }

// CheckType describes one type of check built into pc, such as
// IsFreeOfKeywords: its name, the levels it may run at, how a [[rule]] binds
// its parameters, and the function that runs it. A [[rule]] in pc.toml is a
// configured use of a CheckType. Exactly one of RunFile / RunRepository is set,
// matching Scopes, so the dispatcher never inspects which.
type CheckType struct {
	// Name is rendered verbatim by every renderer; renaming it changes user-facing output.
	Name   string
	Scopes ScopeSet

	// Bind decodes and type-checks a rule's parameters ONCE, at load, and
	// returns a rule bound to them - so nothing is type-asserted afterwards.
	// Called on the ZERO RuleSpec it yields the check's defaults: the defaults
	// live in Bind itself, which is what default-rule synthesis relies on. Bind
	// does not fill the dispatch selector in: a selector carries no check
	// knowledge, so Compile compiles one per scope and sets it.
	Bind func(spec config.RuleSpec, general *config.GeneralConfig) (*BoundRule, error)

	// RunFile acquires this file's content once and hands it to every rule that
	// matched it, so the invocation count per (file, check) is independent of
	// the rule count. ctx bounds the SCAN of acquired content, and only as an
	// UPPER BOUND: an implementation may ignore ctx entirely (the name checks
	// do), and none observes it more finely than once per archive member, per
	// body entry or per streamed chunk - never inside a byte-scan loop. A fired
	// ctx returns the messages collected so far. Acquisition itself does not
	// observe ctx: a single large PDF or OOXML container is extracted whole
	// before the first cancellation point. scope names the dispatch phase; only
	// the keyword check reads it, to tell a file's own content from an archive's
	// members. batch carries what the whole invocation shares - see Batch.
	RunFile func(ctx context.Context, file model.File, scope Scope, batch *Batch, rules []*BoundRule) []model.Message

	// RunRepository is RunFile's twin for the checks that need the whole file
	// set rather than one file.
	RunRepository func(ctx context.Context, repository model.Repository, batch *Batch, rules []*BoundRule) []model.Message
}

// Batch is the state one (check, scope) plan entry shares across ALL its rules.
// It lives on the plan entry rather than on every BoundRule because what it
// holds is a property of the acquisition, which happens once per (file, check),
// not once per rule.
type Batch struct {
	// limits are the scan limits, resolved once at load. The acquisition
	// reads them here rather than from [general] at scan time, so per-rule
	// overrides later are a config-surface change only.
	limits config.Limits

	// admit is the member admission filter an archive-member acquisition runs in
	// front of the per-rule gates: the single member rule's own member selector -
	// every shipped config's case - and the union of their literals otherwise.
	// Compile builds it; nil admits every member.
	admit *config.Selector

	// perRule says the per-rule member gates must still be consulted after
	// admit, because admit is not one rule's own filter. Compile decides it
	// over the WHOLE plan; it must never be inferred from the rules that
	// happen to match one archive, which says nothing about what admit is.
	perRule bool

	// merged is the entry's rules folded into ONE pass over deduplicated units,
	// which every acquisition of a merged scope walks. Compile builds it
	// (buildMergeNodes) for the scopes that run one acquisition per file, the
	// archive-member walk over that acquisition included; it stays nil at the
	// repository scope, whose acquisition never reads it.
	merged *mergeNode

	// junk is the junk test of the archive name checks, which every archive
	// walk asks (parsers.WalkRequest.Junk), so the content scan and the
	// secrets scan leave out what the name listing leaves out. Compile sets
	// it on every entry; nil finds no junk.
	junk func(folder string) bool

	// run is the analysis run the batch serves, which owns the secrets
	// scan's temp directory. It is nil in the Plan, and in a Session that runs
	// no secrets scan; only the batch copies such a Session serves carry it.
	run *Session

	// logger is the diagnostics of the run the batch serves: every batch copy
	// a Session serves carries it. It is nil in the Plan, which discards.
	logger *model.Logger
}

// Logger returns the diagnostics of the run the batch serves; nil (which
// discards) outside a Session. The checks of this package read the field. It
// is exported only for a check defined outside the package, which has no other
// way to reach the run's logger: today that is the fixture check of
// server's contract test, which reports the fixture's diagnostics.
func (b *Batch) Logger() *model.Logger { return b.logger }

// unit is one bound parameter set of one rule: the scan of that set alone,
// closed over what the set binds - its matcher and info string, its
// disallowed-name list. A rule's sets are its units, so the set loop is the
// caller's loop over them rather than a loop inside one closure. Only
// IsFreeOfKeywords and IsValidName take repeated parameter sets; every other
// file-scope bind emits exactly one unit, a check that reads no parameters
// included.
type unit struct {
	// scan scans one acquisition: its entries and their shared lowercase copies -
	// lowered once per acquisition, never once per rule. Both slices are nil
	// for checks that read no content. ctx is observed per body entry at most;
	// the name checks ignore it.
	//
	// file is the file the acquisition read - the name checks report on it, the
	// keyword scan ignores it. The archive-member acquisition hands over the
	// ZERO File: only the keyword check acquires members, and the member's own
	// File is built after a unit reports, to stamp the finding with.
	//
	// CONTRACT: body and lowered are BORROWED for the duration of the call. An
	// implementation may read them but must never retain them (the archive
	// acquisition reuses one pair of slices for every member, and the streamed
	// one hands out the chunk buffer itself).
	scan func(ctx context.Context, file model.File, body, lowered [][]byte) []model.Message

	// keywords is the set a keyword unit binds, zero for every other check:
	// the streamed acquisition collects its matches across chunks and reports
	// them once, as the whole-file scan does.
	keywords keywordSet

	// key is what makes two units of one (check, scope) entry the SAME unit:
	// the parameters they bound, compared ONCE at graph build and never at scan
	// time. Two rules of a check that reads no parameters bind the same key: the
	// loader allows such a check one rule per gate, and the pairs it still admits
	// - the ones splitting on ignoreCase or subject - merge here into the one
	// scan the check has. Every bind that emits a unit sets one, through
	// unitKeyOf; a unit without one merges with nothing.
	key any

	// mask, names and single belong to a merge node's units; a rule's own units
	// carry the zero value. mask holds the bits of the rules that contributed
	// this unit - rule i of the plan entry is 1<<i - names is the attribution
	// interned for "every contributor matched this file", and single is each
	// contributor's own one-element attribution, indexed by that same i. names
	// is nil where the sole contributor is a synthesized default rule, whose
	// findings stay untagged.
	mask   uint64
	names  []string
	single [][]string
}

// unitKeyOf boxes a bind's dedup key, and is the ONE way a unit's key is set:
// its type parameter is constrained to comparable, so a key type that stops
// being comparable - the struct someone extends with a slice - fails to compile
// here rather than panicking at Compile, where the keys are compared with ==.
func unitKeyOf[K comparable](key K) any { return key }

// attribution is the rule names a finding of this unit carries: hit is the
// contributors that matched this file, and must name at least one of them -
// every walk skips a unit no matched rule contributed. The case a file usually
// takes - all of them did - is answered with the slice interned at graph build,
// so tagging a message allocates nothing.
func (u *unit) attribution(hit uint64) []string {
	if hit == u.mask {
		return u.names
	}
	return u.partialAttribution(hit)
}

// partialAttribution names the subset of a unit's contributors that matched
// this file, which is what two rules of one check whose gates disagree about a
// file produce. One contributor is its own interned slice; several are built
// here and shared by every message the caller tags with them - once per
// acquisition on the file and streamed paths, once per member on the archive
// walk, whose contributors are decided per member.
//
// It carries attribution's precondition: hit names a contributor, because
// bits.TrailingZeros64(0) is 64 and single holds one entry per rule.
func (u *unit) partialAttribution(hit uint64) []string {
	if hit&(hit-1) == 0 {
		return u.single[bits.TrailingZeros64(hit)]
	}
	names := make([]string, 0, bits.OnesCount64(hit))
	for rest := hit; rest != 0; rest &= rest - 1 {
		names = append(names, u.single[bits.TrailingZeros64(rest)]...)
	}
	return names
}

// mergeNode is one plan entry's rules folded into a single pass: the entry's
// DEDUPLICATED units, each knowing which of the entry's rules contributed it.
// Rules of one check that bound the same parameters share one unit, so the
// check runs once for a file they all match and reports ONE finding naming all
// of them - where a unit per rule ran the same scan N times and reported N
// identical findings. Compile builds it and nothing writes to it afterwards:
// pool workers scan one entry concurrently.
type mergeNode struct {
	units []unit

	// trivial says the entry holds exactly ONE rule - every shipped config's
	// case - so the rules that matched the file need not be folded into a mask:
	// that rule is among them, or the check would not have been dispatched.
	trivial bool
}

// active is the bits of the rules that matched this file, the mask a unit's own
// is tested against. A trivial entry's one rule is among the matched ones, or
// the check would not have been dispatched; an EMPTY list falls through to the
// loop, whose answer is 0 - nothing matched, so no unit runs.
func (m *mergeNode) active(rules []*BoundRule) uint64 {
	if m.trivial && len(rules) > 0 {
		return 1
	}
	var active uint64
	for _, rule := range rules {
		active |= rule.bit
	}
	return active
}

// BoundRule is one rule of one check, produced once at load. Its runners are
// closures over this rule's concrete typed parameters - its keywords, its
// matcher, its info string, its disallowed-name set - never a sibling field
// over an interface value. A file rule carries units and a repository rule
// applyRepo, matching the CheckType, never both - and a keyword rule that binds
// no unit at all (no parameter set, or every set's keyword list empty) carries
// neither and reports nothing, exactly as its empty matcher list did.
type BoundRule struct {
	Rule string // rule name, as the dead-rule and overlap diagnostics report it

	// Rules is the name set tag stamps onto this rule's findings, interned here
	// at bind - one allocation per rule, never one per message - and shared by
	// every finding it tags. Its sole element is Rule, and it is NIL for a
	// synthesized default rule, whose name names no configuration an operator
	// wrote: Compile clears it once at load, so no acquisition tests for it per
	// message.
	Rules []string

	// bit is this rule's place in its entry's merge node: rule i of
	// PlanEntry.Rules is 1<<i, the same i the rule report indexes its
	// marks by. Compile assigns it to the rules of the merged scopes, the
	// archive-member ones included; every other rule - a repository one, or one
	// bound outside a plan - keeps 0.
	bit uint64

	sel config.Selector // the DISPATCH gate, compiled per scope by Compile

	// Member is the archive-member gate: the rule's own selector, matched
	// against the member path, or against the base of that path where the
	// selector's subject is the name - see matchMember. nil admits every
	// member. Only an archive-member rule carries one.
	Member *config.Selector

	// unfiltered caches "the dispatch selector admits everything", the shipped
	// configs' case: the selection pass tests one bool per (file, rule) instead
	// of walking an empty config. Kept true by setSelectors, the only writer
	// of the dispatch config.
	unfiltered bool

	// baseNames says the dispatch gate's "name" subject means the BASE name of
	// the file's member path (archive-file-list scope, where the synthetic
	// file's Name is the full member path).
	baseNames bool

	// units are this rule's parameter sets, one scan each, in declared order:
	// every one of them runs over every acquisition the rule is handed. They are
	// built at bind and IMMUTABLE afterwards - several workers scan the same
	// rule at once, so whatever a scan mutates stays local to the call.
	units     []unit
	applyRepo func(ctx context.Context, repository model.Repository, batch *Batch, sel *config.Selector) []model.Message

	// junkNames is every name an IsValidName rule disallows, over all its
	// parameter sets; nil for every other check. A folder the rule reports is
	// junk, and what lies below it is left out of every check (junkTest).
	junkNames []string

	// secrets is the secrets scan's knobs, nil for every other check. A rule
	// that carries them writes temp copies: Plan.Begin then hands every
	// entry's batch the run, and gates the run's shared extraction by them.
	secrets *secretAttrs
}

// setSelectors gives a rule the selectors compileRuleSelectors compiled for
// ONE scope: the gate decides whether the rule is dispatched for a file (or an
// archive), the member selector whether it sees an individual archive member,
// and BaseNames whether the gate's "name" subject means the base of a member
// path. It is the only writer of the dispatch selector, because it also
// refreshes the cached unfiltered answer.
func (r *BoundRule) setSelectors(s ruleSelectors) {
	r.sel = s.Gate
	r.Member = s.Member
	r.baseNames = s.BaseNames
	r.unfiltered = s.Gate.Unfiltered()
}

// gateSubjects carries one file's three candidate gate subjects for a whole
// selection pass over it: whatever the rules of every check declare, each is
// read from here. It is the ONE place a file is taken apart for a gate, and a
// dispatch site holds one and re-Sets it per file - a Scratch belongs to one
// goroutine, so no two passes may share a gateSubjects.
type gateSubjects struct {
	path, name, base config.Scratch
}

// set points the three scratches at the next file. Folding is the Scratch's own
// lazy business, so a subject no gate reads costs nothing beyond this call -
// base, read only by the archive-file-list scope's gates, costs the path.Base
// scan everywhere else and no more.
func (s *gateSubjects) set(file model.File) {
	s.path.Set(file.RelPath)
	s.name.Set(file.Name)
	s.base.Set(path.Base(file.Name))
}

// match reports whether this rule's dispatch gate admits the file the Subjects
// carries. It is the selection pass's inner loop, run once per (file, rule), so
// the "admits everything" case - every shipped config's - is a cached bool and
// the body stays small enough to inline; the real matching lives in
// matchSubject, which the empty case never calls.
func (r *BoundRule) match(s *gateSubjects) bool {
	if r.unfiltered {
		return true
	}
	return r.matchSubject(s)
}

// matchSubject matches the gate against the one subject it declares: the
// collection-relative path, the name, or the base of that name where the gate
// reads base names. The caller Sets the Subjects once per file - so an
// ignoreCase LITERAL gate scans a subject folded once for the whole rule loop
// instead of running the regex engine per rule.
func (r *BoundRule) matchSubject(s *gateSubjects) bool {
	if r.sel.Subject() == config.SubjectPath {
		return r.sel.MatchScratch(&s.path)
	}
	if r.baseNames {
		return r.sel.MatchScratch(&s.base)
	}
	return r.sel.MatchScratch(&s.name)
}

// matchMember reports whether this rule's member gate admits the member, read
// from the scratch its subject declares. The caller Sets both scratches once per
// member - so an ignoreCase LITERAL gate scans a subject folded once for the
// whole rule loop instead of running the regex engine per rule - and no
// model.File is built for the decision.
func (r *BoundRule) matchMember(pathSc, nameSc *config.Scratch) bool {
	if r.Member == nil {
		return true
	}
	if r.Member.Subject() == config.SubjectName {
		return r.Member.MatchScratch(nameSc)
	}
	return r.Member.MatchScratch(pathSc)
}

// narrow hands a repository rule only the files its selector admits. An empty
// selector skips the copy and passes the caller's slice unchanged - every
// shipped config's case. Narrowing does not gate the rule: one whose selector
// admits nothing still runs, and can report over an empty set.
func (r *BoundRule) narrow(repository model.Repository) model.Repository {
	if r.sel.Unfiltered() {
		return repository
	}
	files := make([]model.File, 0, len(repository.Files))
	var subjects gateSubjects
	for _, file := range repository.Files {
		subjects.set(file)
		if r.match(&subjects) {
			files = append(files, file)
		}
	}
	repository.Files = files
	return repository
}

// tag stamps the names of the rules that produced these findings onto them, so
// a reader can tell WHICH configured rules reported. Two classes keep an empty
// Rules: the skip acknowledgements a check emits for ITSELF - the acquisition's
// own voice, which no rule name explains - and the findings of a SYNTHESIZED
// default rule, whose name lives in a namespace reserved from operators
// (config.DefaultRulePrefix): it names no configuration the operator wrote, and
// it is rendered to end users. That second class arrives here with no names at
// all - Compile clears them once, at load - so nothing is decided per message.
//
// names is the caller's interned slice: it is assigned, never copied, so every
// tagged message shares one array and tagging allocates nothing.
func tag(names []string, messages []model.Message) []model.Message {
	if len(names) == 0 {
		return messages
	}
	for i := range messages {
		if messages[i].Skipped {
			continue
		}
		messages[i].Rules = names
	}
	return messages
}

// scanUnits runs the scans one acquisition feeds and appends their findings,
// tagged with the rules that produced each of them, to messages. The units are
// the entry's DEDUPLICATED ones, the merge node Compile built: a unit runs ONCE
// however many of the matched rules contributed it, and its finding names all
// of them.
//
// It serves the acquisitions that hold a whole body at once - the small-file,
// OOXML and PDF reads, and the two ends IsNotPublisherPDF reads. The other
// three walk the units themselves, each for a reason of its own: the
// archive-member walk gates per member, the streamed one collects each unit's
// matches across chunks, and the name checks cannot spare this call's frame.
//
// src, when non-nil, stamps the file the acquisition read onto every finding,
// boxing it once for the whole acquisition. The checks that read a file's NAME
// pass nil: their findings carry the file already.
func scanUnits(ctx context.Context, messages []model.Message, file model.File, batch *Batch, rules []*BoundRule, body, lowered [][]byte, src *model.Source) []model.Message {
	merged := batch.merged
	active := merged.active(rules)
	for i := range merged.units {
		u := &merged.units[i]
		hit := u.mask & active
		if hit == 0 {
			continue
		}
		found := u.scan(ctx, file, body, lowered)
		if src != nil {
			found = sourceAll(src, file, found)
		}
		messages = append(messages, tag(u.attribution(hit), found)...)
	}
	return messages
}

// Registry holds every registered check. Its DECLARED ORDER is load-bearing:
// Compile adds the rules to the plan in it, so it is the order the dispatch
// runs the checks of one file in, and therefore the order findings are rendered
// in. lookup is by name; checkDefs preserves the order.
type Registry struct {
	defs  []CheckType
	index map[string]int
}

// lookup returns one check's definition.
func (r Registry) lookup(name string) (CheckType, bool) {
	i, known := r.index[name]
	if !known {
		return CheckType{}, false
	}
	return r.defs[i], true
}

// checkDefs returns the definitions in declared order, as a copy: the order is
// load-bearing, so a caller must not be able to reorder the registry's own
// slice through it.
func (r Registry) checkDefs() []CheckType {
	return append([]CheckType(nil), r.defs...)
}

// len returns the number of registered checks.
func (r Registry) len() int { return len(r.defs) }

// NewRegistry returns the check registry: a constructed value, never an
// init()-populated global, so a caller always knows where it came from.
//
// The order below is the dispatch order the five hard-coded tables this
// registry replaced had (BY_FILE, BY_FILE_ON_ARCHIVE_FILE_LIST,
// BY_FILE_ON_ARCHIVE, BY_REPOSITORY_SECRETS, BY_REPOSITORY - the last two ran as
// separate phases, secrets first). Rendered message order follows it, so it is
// pinned by test, not incidental: do not sort it.
func NewRegistry() Registry {
	defs := []CheckType{
		{Name: "HasOnlyASCII", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindNoParams(hasOnlyASCII), RunFile: runNameRules},
		// Archive members only: CKAN replaces spaces in resource names on download.
		{Name: "HasNoWhiteSpace", Scopes: ScopesOf(ScopeArchiveFileList), Bind: bindNoParams(hasNoWhiteSpace), RunFile: runNameRules},
		{Name: "IsFreeOfKeywords", Scopes: ScopesOf(ScopeFile, ScopeArchiveMember), Bind: bindKeywords, RunFile: runKeywords},
		{Name: "IsValidName", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindValidName, RunFile: runNameRules},
		{Name: "HasFileNameSpecialChars", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindNoParams(hasFileNameSpecialChars), RunFile: runNameRules},
		{Name: "IsFileNameTooLong", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindFileNameTooLong, RunFile: runNameRules},
		{Name: "IsFreeOfSecrets", Scopes: ScopesOf(ScopeRepository), Bind: bindSecrets, RunRepository: runRepositoryRules},
		{Name: "HasReadme", Scopes: ScopesOf(ScopeRepository), Bind: bindHasReadme, RunRepository: runRepositoryRules},
		{Name: "ReadMeContainsTOC", Scopes: ScopesOf(ScopeRepository), Bind: bindReadMeContainsTOC, RunRepository: runRepositoryRules},
		// Not in the old tables: appended, so its finding comes last per file.
		{Name: "IsNotPublisherPDF", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindPublisherPDF, RunFile: runPublisherPDF},
	}
	index := make(map[string]int, len(defs))
	for i, def := range defs {
		index[def.Name] = i
	}
	return Registry{defs: defs, index: index}
}

// runNameRules is RunFile for the checks that read no content: the entry's
// units report through their own bound parameters, and rules that bound the
// same ones share a unit - so a check no rule parameterizes runs once per file
// however many rules matched it. ctx is forwarded but never consulted: a name
// check costs less than testing it would. The findings carry their own Source,
// the file the check read its name from, so nothing is stamped here.
//
// The walk is scanUnits', repeated here rather than called: this acquisition is
// one file name and no I/O, and scanUnits is far past the inlining budget, so
// its frame is a measurable share of the one-rule shape every shipped config
// compiles to. The duplicate is that trade.
func runNameRules(ctx context.Context, file model.File, _ Scope, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message
	merged := batch.merged
	active := merged.active(rules)
	for i := range merged.units {
		u := &merged.units[i]
		hit := u.mask & active
		if hit == 0 {
			continue
		}
		messages = append(messages, tag(u.attribution(hit), u.scan(ctx, file, nil, nil))...)
	}
	return messages
}

// runRepositoryRules is RunRepository for every repository check: each rule
// sees the repository narrowed by its own selector, and is handed that same
// selector plus the batch's scan bounds - it never reads them back off itself.
func runRepositoryRules(ctx context.Context, repository model.Repository, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message
	for _, rule := range rules {
		messages = append(messages, tag(rule.Rules, rule.applyRepo(ctx, rule.narrow(repository), batch, &rule.sel))...)
	}
	return messages
}

// noParams is the dedup key of a check that reads no parameters: every rule of
// such a check binds the same scan, so all of them are one unit - the zero-size
// key makes any two of them equal.
type noParams struct{}

// bindNoParams binds a check that takes no parameters at all: the rule carries
// nothing but its selector, and the zero RuleSpec is as good as any other.
func bindNoParams(check func(model.File) []model.Message) func(config.RuleSpec, *config.GeneralConfig) (*BoundRule, error) {
	return func(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
		if err := rejectParams(spec); err != nil {
			return nil, err
		}
		return &BoundRule{
			Rule:  spec.Name,
			Rules: []string{spec.Name},
			units: []unit{{
				scan: func(_ context.Context, file model.File, _, _ [][]byte) []model.Message {
					return check(file)
				},
				key: unitKeyOf(noParams{}),
			}},
		}, nil
	}
}

// ruleSets returns a rule's parameter sets, the unit the batched runners loop
// over: each [rule.params] table is one set, the repeated [[rule.params]] form
// its N. The zero RuleSpec carries none, which is the check's default. allowed
// names the keys the check reads; any other key is a load error.
func ruleSets(spec config.RuleSpec, allowed ...string) ([]map[string]interface{}, error) {
	for _, set := range spec.Params {
		keys := make([]string, 0, len(set))
		for key := range set {
			keys = append(keys, key)
		}
		sort.Strings(keys) // map order is random; the reported key must not be
		for _, key := range keys {
			if !slices.Contains(allowed, key) {
				if len(allowed) == 0 {
					return nil, fmt.Errorf("check %q takes no parameters", spec.Check)
				}
				return nil, fmt.Errorf("params: unknown key %q (check %q takes %s)", key, spec.Check, strings.Join(allowed, ", "))
			}
		}
	}
	return spec.Params, nil
}

// rejectParams refuses parameters on a check that takes none, so a typo in a
// section name is a load error rather than a silently inert setting.
func rejectParams(spec config.RuleSpec) error {
	sets, err := ruleSets(spec)
	if err != nil {
		return err
	}
	if len(sets) > 0 {
		return fmt.Errorf("check %q takes no parameters", spec.Check)
	}
	return nil
}

// stringList type-checks one list parameter of one set, once, at load.
func stringList(set map[string]interface{}, key string, index int) ([]string, error) {
	value, present := set[key]
	if !present {
		return nil, fmt.Errorf("parameter set %d: %q is required", index+1, key)
	}
	list, ok := value.([]string)
	if !ok {
		return nil, fmt.Errorf("parameter set %d: %q must be a list of strings, got %T", index+1, key, value)
	}
	return list, nil
}

// stringParam type-checks one string parameter of one set, once, at load.
func stringParam(set map[string]interface{}, key string, index int) (string, error) {
	value, present := set[key]
	if !present {
		return "", fmt.Errorf("parameter set %d: %q is required", index+1, key)
	}
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("parameter set %d: %q must be a string, got %T", index+1, key, value)
	}
	return text, nil
}
