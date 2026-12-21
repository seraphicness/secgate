package report

// The limits of the places a report goes to. Each names where its number comes from; the package
// documentation says which of them were read in GitHub's documentation and which could only be taken from
// elsewhere.
const (
	// MaxStepSummaryBytes is the most one step may write to its job summary. "Job summaries are isolated
	// between steps and each step is restricted to a maximum size of 1MiB" (GitHub Docs, "Workflow commands
	// for GitHub Actions", "Step isolation and limits"). The runner compares the size of the file in bytes
	// and, when it is larger, uploads nothing of it (actions/runner, FileCommandManager.cs,
	// AttachmentSizeLimit). A step that also writes other things to its summary has to give Summary a smaller
	// limit.
	MaxStepSummaryBytes = 1 << 20

	// MaxCommentBytes is the most the body of an issue or of a comment may hold. GitHub's documentation does
	// not state the limit; its API refuses a longer body with "Body is too long (maximum is 65536
	// characters)". What a "character" is there is not documented either, so the summary is held to 65,536
	// bytes of UTF-8: then it also has at most that many code points and at most that many UTF-16 units.
	MaxCommentBytes = 65536

	// MinSummaryBytes is the least limit Summary accepts. The headings, leads and tables of the default
	// sections and the lines that say what was left out need up to about 5,000 bytes when every text in them
	// is as long and as wide as it can be (TestSkeletonFitsTheSmallestLimit); below this limit they are not
	// sure to fit. A pointer to the full report (SummaryOptions.FullReport) and sections of the caller's own
	// come on top of that: Summary returns an error rather than a summary without them.
	MinSummaryBytes = 8192

	// MaxSARIFUploadBytes is the most one SARIF file may weigh when it is uploaded. "For each gzip-compressed
	// SARIF file, SARIF upload supports a maximum size of 10 MB" (GitHub Docs, "SARIF support for code
	// scanning", "File compatibility"). The page does not say whether a megabyte is 1000 or 1024 kilobytes,
	// nor whether the size is taken before or after the Base64 encoding the upload wraps the compressed file
	// in; the smaller reading of both is used: the Base64 text of the gzip-compressed file is at most
	// 10,000,000 bytes. No limit for the size before compression is documented.
	MaxSARIFUploadBytes = 10_000_000

	// The number limits of the same page: a file with more is rejected.
	sarifMaxRuns          = 20
	sarifMaxResultsPerRun = 25000
	// sarifShownResults is how many results of a run GitHub keeps ("Only the top 5,000 results will be
	// included, prioritized by severity"). It is the default of SARIFOptions.MaxResultsPerRun: a result that
	// would be dropped on arrival is better left out here, where the report says so.
	sarifShownResults = 5000
	// sarifShownTags is how many tags of a rule GitHub keeps (20 are accepted, "Only 10 tags will be included").
	sarifShownTags = 10
	// sarifMaxDescription bounds the short and the full description of a rule ("Limited to 1024 characters").
	sarifMaxDescription = 1000
)
