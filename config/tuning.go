// tuning.go holds every fixed number of pc that is not a setting: sizes,
// factors, timeouts and counts the code relies on. The values are best guesses
// or measurements; they may need tweaking when inputs or machines change.

package config

import "time"

// Memory: the RAM pool and what each reader reserves in it.
const (
	// MemoryHeadroom is added to maxMemory for Go's soft memory limit (bytes):
	// runtime, scratch and garbage outside the pool.
	MemoryHeadroom = 256 << 20
	// SpoolDivisor sizes the secrets scan's temporary space: maxMemory / SpoolDivisor,
	// taken off the pool while a secrets rule is enabled.
	SpoolDivisor = 4
	// OOXMLCopies: a docx/xlsx reserves this many × the declared size of its parts (library, text,
	// lowercase), a member also its own size; it is skipped when that does not fit in the pool.
	OOXMLCopies = 3
	// TextMemberFactor is the reservation of a text member held whole, in
	// multiples of its size: the bytes plus a lowercase copy of up to 3x; for
	// UTF-16 the bytes, their UTF-8 decoding and its lowercase copy, up to 1.5x each.
	TextMemberFactor = 4
	// PDFTextCopies is how many copies of a PDF's text cap one PDF reserves
	// beside its bytes: pages, joined text and lowercase text.
	PDFTextCopies = 3
	// TextFileReserve is what one top-level text file reserves (bytes): a file
	// read whole or the streamed buffers, each with a lowercase copy up to 3x (a
	// UTF-16 file read whole: its UTF-8 decoding and the lowercase copy, up to 1.5x each).
	TextFileReserve = 5 << 20
	// KeptLowerMax caps the lowercase buffer kept between archive members
	// (bytes); a larger member's copy is dropped with its reservation.
	KeptLowerMax = 1 << 20
)

// Text scan: how text files are read and told from binary ones.
const (
	// StreamChunk is the read size of a streamed text file and the streaming
	// threshold (bytes): larger files are streamed, smaller ones read whole.
	StreamChunk = 1 << 20
	// StreamOverlap is the tail of one chunk carried into the next (bytes), so a
	// keyword across the chunk border is found; a longer keyword may be missed there.
	StreamOverlap = 2 << 10
	// TextSniff is how much of a file or archive member the text-or-binary test
	// reads (bytes).
	TextSniff = 8 << 10
	// PrintablePercent is the share of printable bytes (percent) that makes a
	// sniffed sample text; bytes of 0x80 and up count, so UTF-8 passes.
	PrintablePercent = 95
)

// Archives: bounds of one archive walk or member list.
const (
	// HeaderSlack is how far the unpacked count of a tar.gz may pass its limit
	// inside one tar header read before the stream fails (bytes).
	HeaderSlack = 4 << 20
	// ZipDirectoryMax is the largest zip central directory whose member list is
	// read (bytes): archive/zip holds it whole, ~1.4 million empty entries.
	ZipDirectoryMax = 64 << 20
	// ZipIndexEntry is the memory of one entry of a parsed zip file list (bytes):
	// measured 40.3 MiB for 100,000 members. May need tweaking.
	ZipIndexEntry = 423
	// SevenZipIndexEntry is the same for a 7z file list (bytes): measured 44.2 MiB
	// for 100,000 members. May need tweaking.
	SevenZipIndexEntry = 463
	// ArchivePDFTime bounds the total PDF extraction time of one archive, so
	// many slow PDF members cannot add up to hours.
	ArchivePDFTime = 4 * PDFTimeout
	// ArchiveWorkerDivisor sizes the archive-member pass: the CPU budget /
	// ArchiveWorkerDivisor workers, as extraction memory is the constraint.
	ArchiveWorkerDivisor = 2
	// MinArchiveWorkers is the smallest worker pool of the archive-member pass
	// (never more than the CPU budget).
	MinArchiveWorkers = 2
	// ShortMemberTrim is the unused capacity (bytes) past which a member shorter
	// than declared is copied into an exact-size buffer.
	ShortMemberTrim = 64 << 10
)

// PDF: extraction limits and the helper process pool.
const (
	// PDFTimeout backstops the extraction of one PDF; a constant, not a
	// setting, so a knob cannot tune nondeterminism into the scan.
	PDFTimeout = 30 * time.Second
	// PDFPageText is the text read of each PDF page (bytes), the rest is cut; a dense page
	// measured ~20 KiB. Each PDF reserves PDFTextCopies × maxPDFPages × this; may need tweaking.
	PDFPageText = 128 << 10
	// PDFWasmMemory caps the wasm sandbox of one PDF helper process (bytes; WebAssembly engine only).
	PDFWasmMemory = 1 << 30
	// PDFInputMax is the largest PDF a helper accepts (bytes): with the WebAssembly
	// engine half its memory, the other half is pdfium's working set.
	PDFInputMax = PDFWasmMemory / 2
	// PDFWorkerBase is the memory of one PDF helper process before its
	// document (bytes); measured, may need tweaking.
	PDFWorkerBase = 55 << 20
	// PDFWorkerFactor is the helper's memory per byte of the PDF it reads;
	// measured 4.2-4.5, may need tweaking.
	PDFWorkerFactor = 5
	// PDFWorkerPage is the helper's memory per page of maxPDFPages (bytes);
	// measured 70-290 KiB, may need tweaking.
	PDFWorkerPage = 290 << 10
	// PDFWorkersMax caps the PDF helper processes (never more than the CPU
	// budget); each costs a process and its pdfium.
	PDFWorkersMax = 4
	// PDFWorkerGrace is the slack the parent gives a helper on both ends of a job.
	PDFWorkerGrace = time.Second
	// PDFHelloTimeout bounds the wait for a new helper's greeting: generous, because
	// with the WebAssembly engine the first helper on a machine compiles the module.
	PDFHelloTimeout = 30 * time.Second
	// PDFIdleTimeout retires a helper unused for this long.
	PDFIdleTimeout = 60 * time.Second
	// PDFRetireAge is how long a helper must have been idle before it is ended to
	// free memory: the one just handed back is reused by the next waiting PDF; a guess, may need tweaking.
	PDFRetireAge = time.Second
	// PDFIdleSweep is how often idle helpers are looked at; a helper outlives
	// its last job by one to two PDFIdleTimeout.
	PDFIdleSweep = 60 * time.Second
	// PDFSpawnBackoff is the first window in which a pool that could not start
	// a helper refuses to try again; it doubles per failure.
	PDFSpawnBackoff = 60 * time.Second
	// PDFSpawnBackoffMax caps the doubled PDFSpawnBackoff.
	PDFSpawnBackoffMax = time.Hour
	// PDFRecycleInput retires a helper after a document larger than this
	// (bytes): its memory stays at the high-water mark; a warm respawn costs ~57 ms.
	PDFRecycleInput = 4 << 20
	// PDFRecycleText retires a helper after a document whose text is larger
	// than this (bytes), for the same reason.
	PDFRecycleText = 16 << 20
	// PDFWorkerLogMax is the tail of a helper's stderr the parent keeps (bytes).
	PDFWorkerLogMax = 8 << 10
	// PDFInitCooldown is the delay before a failed PDF runtime init is
	// retried; it doubles per failure.
	PDFInitCooldown = 60 * time.Second
	// PDFInitCooldownMax caps the doubled PDFInitCooldown.
	PDFInitCooldownMax = time.Hour
	// CacheTempAge is the age past which a half-written file of the wasm compilation
	// cache (WebAssembly engine only) is deleted; a younger one may be a compile in progress.
	CacheTempAge = time.Hour
	// PDFPipeRate is the transfer rate (bytes per second) the extraction timer
	// allows for a document's trip through the pipe, on top of the timeout.
	PDFPipeRate = 64 << 20
)

// docx/xlsx: bounds of the OOXML readers.
const (
	// SharedStringBytes is what the xlsx library pre-allocates per declared
	// shared string (bytes); a count above the declared-size limit / this is rejected.
	SharedStringBytes = 16
)

// Checks: bounds of the rule engine and single checks.
const (
	// MergedRulesMax is how many rules of one check one scope may hold: the
	// bits of the uint64 contributor mask.
	MergedRulesMax = 64
	// MinFileWorkers is the smallest worker pool of the file phase, even
	// with a CPU budget of one.
	MinFileWorkers = 2
	// PublisherWindow is how much of each end of a PDF the publisher check
	// reads (bytes): where XMP packet, Info dictionary and Crossmark sit.
	PublisherWindow = 256 << 10
	// InfoStringMax bounds the bytes one PDF Info string is decoded from, so
	// crafted bytes cannot make the publisher scan quadratic.
	InfoStringMax = 2048
	// DOISuffixMax bounds the suffix of one DOI the publisher check reads (bytes).
	DOISuffixMax = 256
	// TOCMissingShown caps the file names listed in one readme TOC message.
	TOCMissingShown = 10
	// SecretLinesShown caps the line numbers listed per secrets rule in one message.
	SecretLinesShown = 5
)

// Secrets scan: its default time and what pc accepts back from betterleaks.
const (
	// DefaultSecretsTimeoutSeconds is the timeoutSeconds of an IsFreeOfSecrets rule that sets none.
	DefaultSecretsTimeoutSeconds = 120
	// SecretsReportMax caps the JSON report accepted from betterleaks (bytes);
	// a larger one aborts the scan instead of exhausting memory.
	SecretsReportMax = 64 << 20
	// SecretsStderrMax caps the betterleaks logging kept for error messages (bytes).
	SecretsStderrMax = 8 << 10
)

// CKAN: bounds of one CKAN call.
const (
	// CKANResponseMax caps how much of a CKAN response is read (bytes).
	CKANResponseMax = 50 << 20
	// CKANIdleTimeout is how long an idle CKAN connection is kept for reuse.
	CKANIdleTimeout = 90 * time.Second
	// CKANIdleConns caps the idle CKAN connections kept per host.
	CKANIdleConns = 4
)

// Server: HTTP bounds and clocks of pc-server.
const (
	// WriteTimeoutMargin is added to the request timeout for the socket write
	// timeout and the drain, so the 504 envelope can still flush.
	WriteTimeoutMargin = 30 * time.Second
	// RequestReadTimeout bounds reading one whole request, body included.
	RequestReadTimeout = 30 * time.Second
	// HeaderReadTimeout bounds reading the request headers: the slowloris guard.
	HeaderReadTimeout = 10 * time.Second
	// ConnIdleTimeout closes a keep-alive connection idle for this long.
	ConnIdleTimeout = 120 * time.Second
	// HeaderBytesMax caps the request headers (bytes).
	HeaderBytesMax = 1 << 20
	// AlertDialTimeout bounds one SMTP alert delivery (dial, handshake, send).
	AlertDialTimeout = 10 * time.Second
	// AlertQueue bounds the backlog of alert mails waiting to be sent.
	AlertQueue = 256
	// AlertCooldown is how long a gate-passed resource_unreadable alert mutes
	// further alerts for the same package.
	AlertCooldown = time.Hour
	// ReadinessTTL is how long a /ready result is cached: bounds the CKAN load
	// of frequent health polls.
	ReadinessTTL = 5 * time.Second
	// ReadinessProbeTimeout caps one CKAN reachability probe of /ready.
	ReadinessProbeTimeout = 5 * time.Second
	// AnalyzeBodyMax caps the /api/v1/analyze request body (bytes); the body
	// is a tiny JSON object.
	AnalyzeBodyMax = 4 << 10
	// FreshnessProbeMax caps the cache freshness probe, on top of the CKAN
	// request timeout: a slower probe cannot pay for itself.
	FreshnessProbeMax = 5 * time.Second
	// CacheHitRefundFactor caps refunded cache hits per client and hour at
	// this many times perIPRequestsPerHour.
	CacheHitRefundFactor = 100
	// AnalysisSlots is 1 by design, not a tunable: maxMemory and the Go memory
	// limit are sized for one analysis at a time; more wait or get 503.
	AnalysisSlots = 1
	// BusyRetryAfter is the Retry-After of a 503 service_busy answer; the
	// message says "try again in a minute".
	BusyRetryAfter = time.Minute
)

// TUI: limits of the terminal interface.
const (
	// DetailEntries is how many entries a details list shows before A is
	// pressed, as in the HTML report: a long list slows every selection.
	DetailEntries = 200
)
