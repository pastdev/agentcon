// Package proxy is bouncer's HTTP(S) proxy. Hosts with a configured service
// are intercepted (TLS terminated with a bouncer-issued certificate) and run
// through the filter chain; other hosts are tunneled or refused.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/pastdev/agentcon/internal/bouncer/audit"
	"github.com/pastdev/agentcon/internal/bouncer/ca"
	"github.com/pastdev/agentcon/internal/bouncer/chain"
	"github.com/pastdev/agentcon/internal/bouncer/creds"
	"github.com/pastdev/agentcon/internal/bouncer/gitproto"
	"github.com/pastdev/agentcon/internal/bouncer/policy"
	"github.com/pastdev/agentcon/internal/bouncer/signer"
	"github.com/pastdev/agentcon/internal/bouncer/subreq"
	"github.com/pastdev/agentcon/pkg/bouncer/config"
	"github.com/pastdev/agentcon/pkg/bouncer/problem"
)

// Backend supplies sessions and compiled policy; implemented by the daemon.
type Backend interface {
	// Session resolves a session token. An empty token asks for the
	// anonymous session, if one is configured.
	Session(token string) (*chain.Session, bool)
	Profile(name string) (*policy.Profile, bool)
	// LiveSession returns sess as it is now, with its current claims, or
	// false once it has ended.
	LiveSession(sess *chain.Session) (*chain.Session, bool)
	// Control serves the /_bouncer/ API.
	Control() http.Handler
}

// Server is the proxy http.Handler.
type Server struct {
	Backend   Backend
	CA        *ca.Authority
	Creds     *creds.Store
	Audit     *audit.Log
	Transport http.RoundTripper
	Dialer    *net.Dialer
	// Signer signs for signer services. Nil refuses every signing request.
	Signer signer.Signer
	Log    zerolog.Logger
	// DisableControl keeps /_bouncer/ off the agent-facing proxy so the
	// management API can listen on a different address.
	DisableControl bool

	tunnelOnce      sync.Once
	publicTransport http.RoundTripper
}

// NewTransport returns the upstream transport. It never uses a proxy from the
// environment: the daemon's own environment may point at itself.
func NewTransport() *http.Transport {
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		s.handleConnect(w, r)
	case r.URL.IsAbs():
		s.handleAbsolute(w, r)
	case strings.HasPrefix(r.URL.Path, "/_bouncer/") && !s.DisableControl:
		s.Backend.Control().ServeHTTP(w, r)
	case strings.HasPrefix(r.URL.Path, "/s/"):
		s.handleReverse(w, r)
	default:
		refuse(w, http.StatusNotFound, chain.TitleNotProxy, "this is a proxy; set HTTPS_PROXY")
	}
}

// proxyToken extracts the session token from Proxy-Authorization (the Basic
// password, or the username if the password is empty).
func (s *Server) proxyToken(r *http.Request) string {
	if h := r.Header.Get("Proxy-Authorization"); strings.HasPrefix(h, "Basic ") {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic ")); err == nil {
			user, pass, _ := strings.Cut(string(raw), ":")
			if pass != "" {
				return pass
			}
			return user
		}
	}
	return ""
}

func (s *Server) proxySession(r *http.Request) (*chain.Session, bool) {
	return s.Backend.Session(s.proxyToken(r))
}

func proxyAuthRequired(w http.ResponseWriter) {
	w.Header().Set("Proxy-Authenticate", `Basic realm="agent-bouncer"`)
	refuse(w, http.StatusProxyAuthRequired, chain.TitleSessionRequired, "missing or unknown session token")
}

func (s *Server) entry(sess *chain.Session, service, request string) audit.Entry {
	e := audit.Entry{Transport: "http", Service: service, Request: request}
	if sess != nil {
		e.Session, e.Label, e.Profile = sess.ID, sess.Label, sess.Profile
	}
	return e
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sess, ok := s.proxySession(r)
	if !ok {
		proxyAuthRequired(w)
		return
	}
	prof, ok := s.Backend.Profile(sess.Profile)
	if !ok {
		refuse(w, http.StatusForbidden, chain.TitleProfileRemoved, "session profile no longer exists")
		return
	}
	target := r.Host
	if _, port := config.SplitHostPort(target); port == "" {
		target = net.JoinHostPort(target, "443")
	}
	svc := prof.MatchHTTP(target)
	if svc == nil && !prof.Tunnels(target) {
		e := s.entry(sess, "", "CONNECT "+target)
		e.Decision, e.Reason, e.Status, e.DurationMS = audit.DecisionDeny, "host not allowed by profile "+prof.Name, 403, time.Since(start).Milliseconds()
		s.Audit.Write(e)
		refuse(w, http.StatusForbidden, chain.TitleDestination, e.Reason)
		return
	}

	// Dial unmatched hosts before accepting the CONNECT so a refusal reaches
	// the client as a status code rather than a dead tunnel.
	var up net.Conn
	var err error
	if svc == nil {
		e := s.entry(sess, "", "CONNECT "+target)
		up, err = s.tunnelDial(r.Context(), prof.AllowPrivate, target)
		if err != nil {
			e.Decision, e.Reason, e.Status = audit.DecisionDeny, err.Error(), 403
			if !errors.Is(err, errNonPublic) {
				e.Decision, e.Status = audit.DecisionError, 502
			}
			s.Audit.Write(e)
			if e.Decision == audit.DecisionDeny {
				refuse(w, e.Status, chain.TitleDestination, err.Error())
			} else {
				fail(w, e.Status, chain.TitleUpstream, err.Error())
			}
			return
		}
		e.Decision = audit.DecisionTunnel
		s.Audit.Write(e)
	}

	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		fail(w, http.StatusInternalServerError, chain.TitleInternal, err.Error())
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = conn.Close()
		return
	}
	client := &bufferedConn{Conn: conn, r: buf.Reader}

	if up != nil {
		splice(client, up)
		return
	}

	// Only TLS can be inspected; anything else to an intercepted host is refused.
	first, err := client.r.Peek(1)
	if err != nil {
		_ = client.Close()
		return
	}
	if first[0] != 0x16 {
		e := s.entry(sess, svc.Config.Name, "CONNECT "+target)
		e.Decision, e.Reason = audit.DecisionDeny, "non-TLS traffic to an intercepted host"
		s.Audit.Write(e)
		_ = client.Close()
		return
	}
	host, _ := config.SplitHostPort(target)
	tlsConn := tls.Server(client, &tls.Config{
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.CA.Leaf(host)
		},
	})
	if err := tlsConn.HandshakeContext(r.Context()); err != nil {
		s.Log.Warn().Err(err).Str("host", host).Msg("TLS handshake with client failed (does it trust the bouncer CA?)")
		_ = tlsConn.Close()
		return
	}
	token := s.proxyToken(r)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, ir *http.Request) {
			if h, _ := config.SplitHostPort(ir.Host); ir.Host != "" && !strings.EqualFold(h, host) {
				refuse(w, http.StatusMisdirectedRequest, chain.TitleBadRequest, "Host header does not match CONNECT target")
				return
			}
			// Re-resolve the session every request: a long-lived tunnel must
			// stop working once its session is revoked or expires, and must
			// pick up profile changes from a config reload.
			sess, ok := s.Backend.Session(token)
			if !ok {
				refuse(w, http.StatusProxyAuthRequired, chain.TitleSessionRequired, "session is no longer valid")
				return
			}
			prof, ok := s.Backend.Profile(sess.Profile)
			if !ok {
				refuse(w, http.StatusForbidden, chain.TitleProfileRemoved, "session profile no longer exists")
				return
			}
			svc := prof.MatchHTTP(target)
			if svc == nil {
				refuse(w, http.StatusForbidden, chain.TitleDestination, "host is no longer an intercepted service")
				return
			}
			u := &url.URL{Scheme: "https", Host: hostForURL(target, "443"), Path: ir.URL.Path, RawPath: ir.URL.RawPath, RawQuery: ir.URL.RawQuery}
			s.intercept(w, ir, sess, prof, svc, u)
		}),
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          nil,
	}
	_ = srv.Serve(newOneConnListener(tlsConn))
}

// hostForURL drops the default port.
func hostForURL(hostport, defPort string) string {
	h, p := config.SplitHostPort(hostport)
	if p == defPort || p == "" {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return net.JoinHostPort(h, p)
}

// handleAbsolute serves plain-HTTP proxy requests (GET http://host/...).
func (s *Server) handleAbsolute(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.proxySession(r)
	if !ok {
		proxyAuthRequired(w)
		return
	}
	prof, ok := s.Backend.Profile(sess.Profile)
	if !ok {
		refuse(w, http.StatusForbidden, chain.TitleProfileRemoved, "session profile no longer exists")
		return
	}
	if r.URL.Scheme != "http" {
		refuse(w, http.StatusBadRequest, chain.TitleBadRequest, "unsupported scheme "+r.URL.Scheme)
		return
	}
	hostport := r.URL.Host
	if _, port := config.SplitHostPort(hostport); port == "" {
		hostport = net.JoinHostPort(hostport, "80")
	}
	u := *r.URL
	u.Host = hostForURL(hostport, "80")
	if svc := prof.MatchHTTP(hostport); svc != nil {
		s.intercept(w, r, sess, prof, svc, &u)
		return
	}
	e := s.entry(sess, "", r.Method+" "+u.String())
	if !prof.Tunnels(hostport) {
		e.Decision, e.Reason, e.Status = audit.DecisionDeny, "host not allowed by profile "+prof.Name, 403
		s.Audit.Write(e)
		refuse(w, http.StatusForbidden, chain.TitleDestination, e.Reason)
		return
	}
	e.Decision = audit.DecisionTunnel
	s.Audit.Write(e)
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL = &u
	removeHopHeaders(out.Header)
	chain.TakeAwait(out.Header)
	resp, err := s.tunnelTransport(prof.AllowPrivate).RoundTrip(out)
	if err != nil {
		if errors.Is(err, errNonPublic) {
			refuse(w, http.StatusForbidden, chain.TitleDestination, err.Error())
			return
		}
		fail(w, http.StatusBadGateway, chain.TitleUpstream, "upstream error: "+err.Error())
		return
	}
	defer func() { _ = resp.Body.Close() }()
	removeHopHeaders(resp.Header)
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	copyFlush(w, resp.Body)
}

// handleReverse serves /s/<token>/<host>/<path>: an escape hatch for tools
// that can't use a proxy. Only configured services are reachable this way.
func (s *Server) handleReverse(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/s/")
	token, rest, _ := strings.Cut(rest, "/")
	hostport, path, _ := strings.Cut(rest, "/")
	sess, ok := s.Backend.Session(token)
	if !ok || token == "" {
		refuse(w, http.StatusUnauthorized, chain.TitleSessionRequired, "unknown session token")
		return
	}
	prof, ok := s.Backend.Profile(sess.Profile)
	if !ok {
		refuse(w, http.StatusForbidden, chain.TitleProfileRemoved, "session profile no longer exists")
		return
	}
	target := hostport
	if _, port := config.SplitHostPort(target); port == "" {
		target = net.JoinHostPort(target, "443")
	}
	svc := prof.MatchHTTP(target)
	if svc == nil {
		refuse(w, http.StatusForbidden, chain.TitleDestination, hostport+" is not a configured service")
		return
	}
	u, err := url.Parse("https://" + hostForURL(target, "443") + "/" + path)
	if err != nil {
		refuse(w, http.StatusBadRequest, chain.TitleBadRequest, "bad path")
		return
	}
	u.RawQuery = r.URL.RawQuery
	s.intercept(w, r, sess, prof, svc, u)
}

// intercept runs one request through a service's chain and writes the result.
func (s *Server) intercept(w http.ResponseWriter, r *http.Request, sess *chain.Session, prof *policy.Profile, svc *policy.Service, u *url.URL) {
	start := time.Now()
	header := r.Header.Clone()
	removeHopHeaders(header)
	keepUpgrade(r.Header, header)
	req := &chain.Request{
		Ctx: r.Context(), Transport: chain.TransportHTTP, Session: sess, Profile: prof.Name, Service: svc.Config.Name,
		Method: r.Method, URL: u, Header: header, Body: chain.NewBody(r.Body),
		SignerRequest: svc.Config.Signer != nil, AwaitApproval: chain.TakeAwait(header),
	}
	e := s.entry(sess, svc.Config.Name, req.Describe())
	defer func() {
		e.DurationMS = time.Since(start).Milliseconds()
		s.Audit.Write(e)
	}()

	err := chain.CheckMethod(r.Method)
	if err == nil && (r.Method == http.MethodConnect || r.Method == http.MethodTrace) {
		err = fmt.Errorf("method %s is not allowed to an intercepted service", r.Method)
	}
	if err == nil {
		err = subreq.Check(req)
	}
	if err != nil {
		e.Decision, e.By, e.Reason, e.Status = audit.DecisionDeny, byBouncer, err.Error(), http.StatusBadRequest
		writeDenial(w, &chain.Denial{By: byBouncer, Reason: err.Error(), Status: http.StatusBadRequest, Title: chain.TitleBadRequest})
		return
	}
	h := chain.Build(svc.Filters, s.terminal(svc, r.ContentLength))
	resp, _ := h(req)
	if resp.Denial != nil {
		e.Decision, e.By, e.Reason, e.Status = audit.DecisionDeny, resp.Denial.By, resp.Denial.Reason, resp.Denial.Status
		e.ProblemType = resp.Denial.ProblemType()
		if result := pushRejection(req, resp.Denial); result != nil {
			// Consume the pack so the client reads our response instead of
			// failing mid-upload.
			_, _ = io.Copy(io.Discard, io.LimitReader(req.Body.Reader(), 1<<30))
			w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(result)
			return
		}
		writeDenial(w, resp.Denial)
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		return
	}
	e.Decision, e.By, e.Status = audit.DecisionAllow, req.AllowedBy, resp.Status
	e.Credentials = req.Credentials
	s.writeResponse(w, resp)
}

// pushRejection renders a denied git push as a receive-pack result, which
// git displays far better than an HTTP error.
func pushRejection(req *chain.Request, d *chain.Denial) []byte {
	if !req.IsPushRequest() {
		return nil
	}
	push, err := req.Push()
	if err != nil {
		return nil
	}
	return gitproto.RejectPush(push, fmt.Sprintf("denied by %s: %s", d.By, d.Reason))
}

// byBouncer names Bouncer itself as the denier of its own checks.
const byBouncer = "bouncer"

// writeDenial sends d as a problem, naming its denier in a header too.
func writeDenial(w http.ResponseWriter, d *chain.Denial) {
	if d.By != "" {
		w.Header().Set("X-Bouncer-Denied-By", d.By)
	}
	_ = problem.Write(w, d.Problem())
}

// refuse sends a denial Bouncer made itself, outside any policy chain.
func refuse(w http.ResponseWriter, status int, title, detail string) {
	writeDenial(w, &chain.Denial{By: byBouncer, Reason: detail, Status: status, Title: title})
}

// fail sends an error that is no one's denial, such as an upstream
// failure.
func fail(w http.ResponseWriter, status int, title, detail string) {
	_ = problem.Write(w, problem.Problem{Title: title, Status: status, Detail: detail})
}

func (s *Server) writeResponse(w http.ResponseWriter, resp *chain.Response) {
	if resp.Status == http.StatusSwitchingProtocols && resp.Upgrade != nil {
		s.writeUpgrade(w, resp)
		return
	}
	h := resp.Header
	removeHopHeaders(h)
	copyHeader(w.Header(), h)
	body := io.NopCloser(strings.NewReader(""))
	if resp.Body != nil {
		body = resp.Body.Reader()
		if n := resp.Body.Len(); n >= 0 {
			w.Header().Set("Content-Length", fmt.Sprint(n))
		}
	}
	defer func() { _ = body.Close() }()
	w.WriteHeader(resp.Status)
	copyFlush(w, body)
}

func (s *Server) writeUpgrade(w http.ResponseWriter, resp *chain.Response) {
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = resp.Upgrade.Close()
		return
	}
	_, _ = fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\n")
	_ = resp.Header.Write(buf)
	_, _ = buf.WriteString("\r\n")
	if err := buf.Flush(); err != nil {
		_ = conn.Close()
		_ = resp.Upgrade.Close()
		return
	}
	splice(&bufferedConn{Conn: conn, r: buf.Reader}, resp.Upgrade)
}

func copyHeader(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// copyFlush streams a body, flushing as data arrives (for SSE and long polls).
func copyFlush(w http.ResponseWriter, r io.Reader) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func removeHopHeaders(h http.Header) {
	for _, f := range h.Values("Connection") {
		for _, name := range strings.Split(f, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

// keepUpgrade restores the headers needed to forward a protocol upgrade.
func keepUpgrade(orig, h http.Header) {
	if up := orig.Get("Upgrade"); up != "" && strings.Contains(strings.ToLower(orig.Get("Connection")), "upgrade") {
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", up)
	}
}

// splice copies bidirectionally until both directions finish.
func splice(a io.ReadWriteCloser, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src io.ReadWriteCloser) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// bufferedConn is a hijacked conn whose reads go through the server's buffer.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) } //nolint:wrapcheck // io.Reader contract: io.EOF must be returned unwrapped

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite() //nolint:wrapcheck // thin adapter: return the wrapped conn's error as-is
	}
	return c.Close() //nolint:wrapcheck // thin adapter: return the wrapped conn's error as-is
}

// oneConnListener hands a single connection to http.Server and then blocks
// until that connection closes, so Serve returns when the client is done.
type oneConnListener struct {
	conn      net.Conn
	once      sync.Once
	closeOnce sync.Once
	closed    chan struct{}
}

func newOneConnListener(c net.Conn) *oneConnListener {
	l := &oneConnListener{closed: make(chan struct{})}
	l.conn = &notifyCloseConn{Conn: c, onClose: func() { _ = l.Close() }}
	return l
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type notifyCloseConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *notifyCloseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.onClose)
	return err //nolint:wrapcheck // thin adapter: return the wrapped conn's error as-is
}

// terminal is the end of a service's chain: the in-process signer for a
// signer service, which never forwards, and the upstream forwarder otherwise.
func (s *Server) terminal(svc *policy.Service, origLength int64) chain.Handler {
	if svc.Config.Signer == nil {
		return s.forwarder(svc, origLength)
	}
	sg := s.Signer
	if sg == nil {
		sg = noSigner{}
	}
	return signer.Terminal(svc.Config, sg, s.Log)
}

type noSigner struct{}

func (noSigner) Sign(context.Context, config.OpenPGPKey, []byte) (*signer.Signature, error) {
	return nil, errors.New("no signer is configured")
}

// Subrequest implements chain.SubrequestFunc. A filter's subrequest goes
// through the chain of the service its host matches, or the profile's
// tunnel rules, exactly as an agent request to the same URL would.
func (s *Server) Subrequest(parent *chain.Request, caller chain.SubrequestCaller, spec chain.SubrequestSpec) (*chain.Response, *url.URL, error) {
	r := &subreq.Router{
		Session:  s.Backend.LiveSession,
		Profile:  s.Backend.Profile,
		Terminal: s.terminal,
		Tunnel:   s.tunnelSubrequest,
		Audit:    s.Audit.Write,
	}
	return r.Do(parent, caller, spec) //nolint:wrapcheck // the router's errors are the messages filters see
}

// tunnelSubrequest sends a subrequest to a host the profile has no service
// for. Like a tunneled agent request, it carries no credential.
func (s *Server) tunnelSubrequest(prof *policy.Profile, req *chain.Request) (*chain.Response, error) {
	length := req.Body.Len()
	var body io.ReadCloser = http.NoBody
	if length != 0 {
		body = req.Body.Reader()
	}
	out, err := http.NewRequestWithContext(req.Ctx, req.Method, req.URL.String(), body)
	if err != nil {
		return nil, fmt.Errorf("subrequest: %w", err)
	}
	out.Header = req.Header.Clone()
	out.ContentLength = length
	resp, err := s.tunnelTransport(prof.AllowPrivate).RoundTrip(out)
	if err != nil {
		return nil, fmt.Errorf("subrequest: tunnel: %w", err)
	}
	removeHopHeaders(resp.Header)
	return &chain.Response{Status: resp.StatusCode, Header: resp.Header, Body: chain.NewBody(resp.Body)}, nil
}
