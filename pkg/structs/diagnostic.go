package structs

// DiagLevel is the severity of a Diagnostic. Producers set it from the
// constants below and both consumers (the report model's errors/warnings
// split, the server's slog severity mapping) switch on those same constants,
// so the set is closed by use rather than by an untyped literal matching by
// luck.
type DiagLevel string

const (
	DiagError   DiagLevel = "error"
	DiagWarning DiagLevel = "warning"
	DiagInfo    DiagLevel = "info"
)

// Diagnostic is an operator-facing note about the RUN rather than about the
// data: an unreadable archive, a check that panicked, a rule that matched no
// file. Checks report findings as Message; everything about how the scan itself
// went is a Diagnostic.
//
// AUDIENCE PROTOCOL. Subject is what splits the two classes:
//
//   - Subject == "": run-wide. Operator only - CLI diagnostics, server log.
//     Configuration diagnostics (a rule that matches nothing) belong here and
//     must leave Subject empty.
//   - Subject != "": concerns one file, named by its display name, never a
//     path. The raw text still goes to the operator only, but the server
//     additionally emits ONE path-free "not scanned" acknowledgement per
//     distinct file (File when set, else Subject) into the depositor-facing
//     response.
//
// The outputs never serialize a Diagnostic: the report model copies it into a
// report.Notice, so a field added here reaches no response by itself.
type Diagnostic struct {
	Level   DiagLevel
	Message string
	// Timestamp is RFC3339, stamped when the diagnostic is emitted.
	Timestamp string
	Subject   string
	// File is the file a per-file diagnostic is about, nil when the producer
	// had only its name. The report model derives the notice's name and path
	// from it, and the server and report.Build join a diagnostic to its
	// subject by File.Path (and RelPath for a member): a producer must pass
	// the File value the collector produced (NewMember's for a member), not
	// one it built itself. It holds no MemberNames.
	File *File
}
