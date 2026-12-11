// Package chain is bouncer's transport-independent policy core: the request
// model filters see, the servlet-style filter chain, and declarative rules.
package chain

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/pastdev/agentcon/internal/bouncer/gitobject"
	"github.com/pastdev/agentcon/internal/bouncer/gitproto"
	"github.com/pastdev/agentcon/internal/bouncer/gql"
	"github.com/pastdev/agentcon/pkg/bouncer/claims"
	"github.com/pastdev/agentcon/pkg/bouncer/config"
	"github.com/pastdev/agentcon/pkg/bouncer/problem"
)

const (
	TransportHTTP = "http"
	TransportSSH  = "ssh"
)

// Session identifies an agent session.
type Session struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Profile string `json:"profile"`
	// Claims are trusted facts about the session. A request holds a copy
	// taken when it arrived. It is never nil for a session from the daemon.
	Claims claims.Set `json:"claims"`
	// Instance identifies this session among any that reuse its ID after it
	// ends or expires. It is not secret, but filters and the control API
	// never see it.
	Instance string `json:"-"`
	// Shared marks a session used by many clients (the anonymous profile);
	// "for this session" approvals are not remembered for it, and it never
	// gains claims.
	Shared bool `json:"-"`
}

// Clone returns a copy that shares no claims with s.
func (s *Session) Clone() *Session {
	c := *s
	c.Claims = s.Claims.Clone()
	return &c
}

// SSHInfo describes an SSH channel request.
type SSHInfo struct {
	Host string `json:"host"`
	User string `json:"user"`
	// Kind is git, exec, shell, sftp or forward.
	Kind      string `json:"kind"`
	Command   string `json:"command,omitempty"`
	Subsystem string `json:"subsystem,omitempty"`
	// Target is host:port for port forwards.
	Target string `json:"target,omitempty"`
	// Env holds the allowlisted environment variables the client set.
	Env map[string]string `json:"env,omitempty"`
}

// Request is what filters and rules evaluate. For HTTP it is an intercepted
// request; for SSH it is a channel request (exec, shell, ...).
type Request struct {
	Ctx       context.Context
	Transport string
	Session   *Session
	Profile   string
	Service   string

	// HTTP
	Method string
	URL    *url.URL
	Header http.Header
	// Body is the HTTP request body, or for SSH the client's stdin stream.
	Body *Body

	SSH *SSHInfo

	// AllowedBy records which rule or default let the request through, for the audit log.
	AllowedBy string
	// SkipCredential means forward without injecting or substituting the
	// service credential. Used when no rule matched and the profile
	// unmatched mode is tunnel.
	SkipCredential bool
	// SignerRequest marks a request to a signer service. Describe then adds
	// the requested key and a digest of the object, never its contents.
	SignerRequest bool
	// Subrequest is set when a filter made this request with subrequest().
	Subrequest *SubrequestInfo
	// Parent is the request a subrequest was made for, or nil.
	Parent *Request
	// AwaitApproval is set when the request sent AwaitHeader, or, for a
	// subrequest, when the request that started it must wait.
	AwaitApproval bool
	// committed is set once the request was forwarded with a method that
	// is not safe to repeat, or a filter sent such a subrequest for it.
	committed atomic.Bool
	// Placeholders maps each one-time placeholder the calling filter run
	// issued to its credential name. Only a subrequest carries them.
	Placeholders map[string]string
	// RuleCredentials are the elevated credentials the matched rule's
	// subrequest.credentials lets this request use.
	RuleCredentials []string
	// Credentials names the credentials the request was sent with, set by
	// the terminal handler for the audit log.
	Credentials []string

	gitOnce sync.Once
	git     *gitproto.Info

	pushOnce sync.Once
	push     *gitproto.Push
	pushErr  error

	gqlOnce sync.Once
	gqlOps  []gql.Operation
	gqlErr  error
}

// Host returns the upstream hostname (without port).
func (r *Request) Host() string {
	if r.SSH != nil {
		return r.SSH.Host
	}
	if r.URL == nil {
		return ""
	}
	return r.URL.Hostname()
}

// Path is the percent-decoded URL path.
func (r *Request) Path() string {
	if r.URL == nil {
		return ""
	}
	return r.URL.Path
}

// RawPath is the URL path as sent, with percent-encoding intact.
func (r *Request) RawPath() string {
	if r.URL == nil {
		return ""
	}
	return r.URL.EscapedPath()
}

// Git returns git protocol info if this is a git request, else nil.
func (r *Request) Git() *gitproto.Info {
	r.gitOnce.Do(func() {
		switch r.Transport {
		case TransportHTTP:
			if r.URL != nil {
				r.git, _ = gitproto.FromHTTP(r.URL.Path, r.URL.Query())
				// A push body is a push wherever it's sent: servers may route
				// URL shapes we don't recognize, and ref policy must still run.
				if r.isPushContent() && (r.git == nil || r.git.Service != gitproto.ServiceReceivePack) {
					repo := strings.TrimSuffix(strings.TrimRight(r.URL.Path, "/"), "/git-receive-pack")
					r.git = &gitproto.Info{Service: gitproto.ServiceReceivePack, Repo: strings.TrimSuffix(strings.Trim(repo, "/"), ".git")}
				}
			}
		case TransportSSH:
			if r.SSH != nil && r.SSH.Command != "" {
				r.git, _ = gitproto.FromSSHCommand(r.SSH.Command)
			}
		}
	})
	return r.git
}

// Push parses the ref updates of a git push. It returns an empty Push for
// git requests that carry no commands (e.g. the ref advertisement), and nil
// for non-push requests.
func (r *Request) Push() (*gitproto.Push, error) {
	g := r.Git()
	if g == nil || g.Service != gitproto.ServiceReceivePack {
		return nil, nil
	}
	r.pushOnce.Do(func() {
		if r.Transport == TransportHTTP && !r.IsPushRequest() {
			r.push = &gitproto.Push{}
			return
		}
		if r.Body == nil {
			r.push = &gitproto.Push{}
			return
		}
		src := r.Body.PeekReader()
		if r.Header != nil && strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
			zr, err := gzip.NewReader(src)
			if err != nil {
				r.pushErr = fmt.Errorf("gzip push body: %w", err)
				return
			}
			src = zr
		}
		r.push, r.pushErr = gitproto.ParsePush(src)
	})
	return r.push, r.pushErr
}

func (r *Request) isPushContent() bool {
	if r.Header == nil {
		return false
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return ct == gitproto.PushContentType
}

// IsPushRequest reports whether an HTTP request carries push commands (as
// opposed to the ref advertisement that precedes a push).
func (r *Request) IsPushRequest() bool {
	if r.Transport != TransportHTTP || r.Method != http.MethodPost || r.URL == nil {
		return false
	}
	return strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), "/git-receive-pack") || r.isPushContent()
}

// GraphQL summarizes the GraphQL operations in the request, or returns nil
// if it isn't a GraphQL request.
func (r *Request) GraphQL() ([]gql.Operation, error) {
	r.gqlOnce.Do(func() {
		if r.Transport != TransportHTTP {
			return
		}
		var body []byte
		if r.Method != http.MethodGet && r.Body != nil {
			body, r.gqlErr = r.Body.ReadAll()
			if r.gqlErr != nil {
				return
			}
			if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
				body, r.gqlErr = gunzip(body)
				if r.gqlErr != nil {
					return
				}
			}
		}
		r.gqlOps, r.gqlErr = gql.FromHTTP(r.Method, r.URL.Query(), r.Header, body)
	})
	return r.gqlOps, r.gqlErr
}

// gunzip decodes a gzip body, bounded like any inspected body.
func gunzip(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("gzip body: %w", err)
	}
	out, err := io.ReadAll(io.LimitReader(zr, MaxBuffer+1))
	if err != nil {
		return nil, fmt.Errorf("gzip body: %w", err)
	}
	if len(out) > MaxBuffer {
		return nil, ErrTooLarge
	}
	return out, nil
}

// Describe is a short human description, used in prompts and logs.
// A git push includes each ref update (create/update/delete plus the ref).
// A GraphQL request includes operation type, name, and top-level fields.
func (r *Request) Describe() string {
	s := r.describeTransport()
	if r.SignerRequest {
		return s + " " + r.describeSigner()
	}
	if extra := r.describeGitUpdates(); extra != "" {
		return s + " " + extra
	}
	if extra := r.describeGraphQL(); extra != "" {
		return s + " " + extra
	}
	return s
}

func (r *Request) describeTransport() string {
	if r.SSH != nil {
		s := fmt.Sprintf("ssh %s@%s %s", r.SSH.User, r.SSH.Host, r.SSH.Kind)
		switch {
		case r.SSH.Command != "":
			s += ": " + r.SSH.Command
		case r.SSH.Subsystem != "":
			s += ": " + r.SSH.Subsystem
		case r.SSH.Target != "":
			s += " to " + r.SSH.Target
		}
		return s
	}
	if r.URL == nil {
		return r.Method
	}
	return r.Method + " " + r.URL.Host + r.URL.RequestURI()
}

// describeSigner summarizes a signing request. The key is the agent's value,
// so an unparsable one is quoted.
func (r *Request) describeSigner() string {
	key := "none"
	if r.URL != nil {
		if ks := r.URL.Query()["key"]; len(ks) > 0 {
			key = strconv.Quote(ks[0])
			if id, err := config.NormalizeKeyID(ks[0]); err == nil {
				key = id
			}
		}
	}
	if r.Body == nil {
		return "key=" + key + " bytes=0"
	}
	body, err := r.Body.ReadAll()
	if err != nil {
		return "key=" + key + " body=unreadable"
	}
	typ, err := gitobject.Check(body)
	if err != nil {
		typ = "invalid"
	}
	return fmt.Sprintf("key=%s sha256=%x bytes=%d type=%s", key, sha256.Sum256(body), len(body), typ)
}

func (r *Request) describeGitUpdates() string {
	push, err := r.Push()
	if err != nil || push == nil || len(push.Updates) == 0 {
		return ""
	}
	parts := make([]string, 0, len(push.Updates))
	for _, u := range push.Updates {
		parts = append(parts, u.Type+" "+u.Ref)
	}
	return strings.Join(parts, ", ")
}

func (r *Request) describeGraphQL() string {
	ops, err := r.GraphQL()
	if err != nil || len(ops) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ops))
	for _, op := range ops {
		s := op.Type
		if op.Name != "" {
			s += " " + op.Name
		}
		if len(op.Fields) > 0 {
			s += " " + strings.Join(op.Fields, ",")
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

// Response is what a chain produces: an upstream response, a synthetic
// response from a filter, or a denial.
type Response struct {
	Status int
	Header http.Header
	Body   *Body
	// Upgrade is the upstream connection after a 101 Switching Protocols.
	Upgrade io.ReadWriteCloser
	Denial  *Denial
	// UpstreamErr is set when the upstream could not be reached and Status
	// is a synthetic 502. The agent sees only the 502. A subrequest rejects
	// with this error instead, since there is no upstream response.
	UpstreamErr error
}

// Problem titles for the errors Bouncer writes. A denial that sets no
// title uses DefaultDenialTitle.
const (
	DefaultDenialTitle   = "Request denied"
	TitleDestination     = "Destination not allowed"
	TitleSessionRequired = "Session required"
	TitleProfileRemoved  = "Session profile removed"
	TitleBadRequest      = "Bad request"
	TitleUpstream        = "Upstream error"
	TitleCredential      = "Credential unavailable" //nolint:gosec // a problem title, not a credential
	TitleNotProxy        = "Not a proxy request"
	TitleInternal        = "Internal error"
)

// Denial explains why a request was refused.
type Denial struct {
	By     string
	Reason string
	Status int
	// Type is the problem type URI. Empty is about:blank.
	Type string
	// Title is the problem title. Empty is DefaultDenialTitle.
	Title string
	// Extensions are extra problem members. They never hold denied_by,
	// which Problem adds from By.
	Extensions map[string]any
}

// ProblemType returns d's problem type for the audit log, or "" when it is
// about:blank.
func (d *Denial) ProblemType() string {
	if d.Type == problem.Blank {
		return ""
	}
	return d.Type
}

// Problem returns d as the problem details an HTTP client receives.
func (d *Denial) Problem() problem.Problem {
	p := problem.Problem{Type: d.Type, Title: d.Title, Status: d.Status, Detail: d.Reason}
	if p.Type == "" {
		p.Type = problem.Blank
	}
	if p.Title == "" {
		p.Title = DefaultDenialTitle
	}
	if p.Status == 0 {
		p.Status = http.StatusForbidden
	}
	if len(d.Extensions) > 0 || d.By != "" {
		p.Extensions = make(map[string]any, len(d.Extensions)+1)
		for k, v := range d.Extensions {
			p.Extensions[k] = v
		}
		if d.By != "" {
			p.Extensions["denied_by"] = d.By
		}
	}
	return p
}

// Deny builds a denial response.
func Deny(by, reason string) *Response {
	return &Response{Status: http.StatusForbidden, Denial: &Denial{By: by, Reason: reason, Status: http.StatusForbidden}}
}

// Allowed is the terminal response for transports with no upstream response to
// return through the chain (SSH channel requests).
func Allowed() *Response { return &Response{Status: http.StatusOK} }
