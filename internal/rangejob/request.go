// Package rangejob is the contract between the range's host side and its guest (ADR 0011): the job
// disk and the trials. The runner that read agents' requests from an inbox is gone (ADR 0093); what
// is left of its request is the limits the job disk and the trials still keep.
package rangejob

// Limits a job keeps (ADR 0011, point 5).
const (
	MaxTrials   = 3
	MaxTimeoutS = 300
)
