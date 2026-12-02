package model

// DiagLevel is the severity of a Diagnostic.
type DiagLevel string

const (
	DiagError   DiagLevel = "error"
	DiagWarning DiagLevel = "warning"
	DiagInfo    DiagLevel = "info"
)

// Diagnostic is an operator-facing note about the run, not about the data. One
// with a File may be shown to the depositor; one without is for the operator
// only.
type Diagnostic struct {
	Level   DiagLevel
	Message string
	// Timestamp is RFC3339, stamped when the diagnostic is emitted.
	Timestamp string
	Subject   string
	// File is the file a per-file diagnostic is about, nil when the producer
	// had only its name.
	File *File
}
