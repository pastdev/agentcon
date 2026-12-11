package chain

import (
	"errors"
	"net/http"
	"strings"

	"github.com/pastdev/agentcon/pkg/bouncer/claims"
	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
)

// What an opted-in ask or claim request does when no operator watches for
// prompts.
const (
	// UnwatchedWait raises the prompt and waits, as every caller did
	// before watchers existed. It is the default.
	UnwatchedWait = "wait"
	// UnwatchedRetry fails fast with an approval-required denial, unless
	// the request asked to wait with AwaitHeader.
	UnwatchedRetry = "retry"
)

// AwaitHeader opts one request into waiting for an operator who is not
// watching. Only AwaitValue counts.
const (
	AwaitHeader = "X-Bouncer-Await-Approval"
	AwaitValue  = "1"
)

// ApprovalRequiredType is the problem type of an approval-required denial.
const ApprovalRequiredType = "https://github.com/pastdev/agentcon/blob/master/docs/bouncer.md#approval-required"

// ErrApprovalRequired is returned by an opted-in ask or claim request that
// would have prompted while nobody watches. Nothing was raised.
var ErrApprovalRequired = errors.New("approval required: no operator watching")

// ValidUnwatched reports whether mode is an unwatched setting. Empty is
// UnwatchedWait.
func ValidUnwatched(mode string) bool {
	return mode == "" || mode == UnwatchedWait || mode == UnwatchedRetry
}

// TakeAwait removes AwaitHeader from h and reports whether it asked to
// wait. Bouncer strips the header from every request, so neither filters
// nor upstreams see it.
func TakeAwait(h http.Header) bool {
	if h == nil {
		return false
	}
	v := h.Values(AwaitHeader)
	h.Del(AwaitHeader)
	return len(v) == 1 && strings.TrimSpace(v[0]) == AwaitValue
}

// Unwatched returns the unwatched mode that applies to req. SSH has no
// header to opt back in with, so an SSH request always waits. A request
// that already sent a write waits too, since a retry would repeat it.
func (r *Request) Unwatched(mode string) string {
	if r == nil || r.Transport == TransportSSH || mode != UnwatchedRetry || r.committed.Load() {
		return UnwatchedWait
	}
	return UnwatchedRetry
}

// safeMethod reports whether repeating a request with method has no side
// effect, as HTTP defines GET, HEAD, and OPTIONS.
func safeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// commit marks r committed when method is not safe to repeat.
func (r *Request) commit(method string) {
	if r != nil && r.Transport == TransportHTTP && !safeMethod(method) {
		r.committed.Store(true)
	}
}

// MustWait reports whether a prompt for r, or for any subrequest made for
// it, must wait rather than fail fast: the client asked to wait, cannot
// send the header because it is SSH, or r already sent a write.
func (r *Request) MustWait() bool {
	return r != nil && (r.AwaitApproval || r.Transport == TransportSSH || r.committed.Load())
}

// CommitSubrequest marks r committed when a filter sends a subrequest for
// it with method, so a later prompt does not invite a retry that would
// repeat the subrequest.
func (r *Request) CommitSubrequest(method string) {
	if r != nil && !safeMethod(method) {
		r.committed.Store(true)
	}
}

// ApprovalRequired builds the denial for an opted-in prompt that nobody is
// watching for. claim is set for a claim prompt and nil for a confirm.
func ApprovalRequired(by, message string, claim *claims.Claim) *Response {
	kind := prompt.KindConfirm
	if claim != nil {
		kind = prompt.KindClaim
	}
	ext := map[string]any{
		"retry_header": AwaitHeader,
		"retry_value":  AwaitValue,
		"prompt_kind":  string(kind),
		"prompt":       message,
	}
	if claim != nil {
		ext["claim"] = map[string]string{"type": claim.Type, "value": claim.Value}
	}
	detail := message
	if detail != "" && !strings.HasSuffix(detail, " ") {
		detail += " "
	}
	detail += "No operator is watching for prompts. Retry with " + AwaitHeader + ": " + AwaitValue + " to wait for an answer."
	return &Response{Status: http.StatusPreconditionRequired, Denial: &Denial{
		By: by, Reason: detail, Status: http.StatusPreconditionRequired,
		Type: ApprovalRequiredType, Title: "Operator approval required", Extensions: ext,
	}}
}
