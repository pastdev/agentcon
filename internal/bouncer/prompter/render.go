package prompter

import (
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/text/width"

	"github.com/pastdev/agentcon/internal/bouncer/approval"
	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
	"github.com/pastdev/agentcon/pkg/term"
)

// Style says what the terminal can show. The zero Style is plain: no
// color, no redraw, Unicode codes, and 80 columns.
type Style struct {
	// Color uses ANSI colors.
	Color bool
	// ASCII uses ASCII codes and marks, for a locale that is not UTF-8.
	ASCII bool
	// Redraw redraws the input line each second, with a live countdown.
	Redraw bool
	// Watch marks a terminal given over to watching. It sets the terminal
	// title, rings the bell once per prompt, and prints the history
	// legend.
	Watch bool
	// Width returns the terminal width in columns. Nil or a result below
	// 20 means 80.
	Width func() int
}

// StyleFor picks the style for output written to out. Only a terminal
// whose ANSI support can be established gets color, redraw, and the
// title. Anything else gets the plain style, which needs no escapes.
func StyleFor(out io.Writer, watch bool) Style {
	f, ok := out.(*os.File)
	if !ok {
		return Style{ASCII: true}
	}
	fd := int(f.Fd())
	if !term.IsTerminal(fd) || !term.EnableVT(fd) {
		return Style{ASCII: true}
	}
	return DetectStyle(os.Getenv, func() int { return term.Width(fd) }, watch)
}

// DetectStyle picks the style for a terminal from the environment and its
// width. getenv is os.Getenv in production.
func DetectStyle(getenv func(string) string, widthOf func() int, watch bool) Style {
	dumb := getenv("TERM") == "dumb"
	locale := getenv("LC_ALL")
	if locale == "" {
		locale = getenv("LC_CTYPE")
	}
	if locale == "" {
		locale = getenv("LANG")
	}
	l := strings.ToLower(locale)
	return Style{
		Color:  getenv("NO_COLOR") == "" && !dumb,
		ASCII:  !strings.Contains(l, "utf-8") && !strings.Contains(l, "utf8"),
		Redraw: !dumb,
		Watch:  watch,
		Width:  widthOf,
	}
}

func (s Style) width() int {
	if s.Width == nil {
		return 80
	}
	if w := s.Width(); w >= 20 {
		return w
	}
	return 80
}

// SGR codes.
const (
	sgrBold    = "1"
	sgrDim     = "2"
	sgrRed     = "31"
	sgrGreen   = "32"
	sgrYellow  = "33"
	sgrBlue    = "34"
	sgrMagenta = "35"
	sgrCyan    = "36"
)

// sessionColors are picked by session id. Red means denied and blue is
// the profile's, so neither is used.
var sessionColors = [6]string{sgrGreen, sgrCyan, sgrMagenta, sgrYellow, "92", "96"}

func (s Style) paint(code, text string) string {
	if !s.Color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s Style) ellipsis() string {
	if s.ASCII {
		return "..."
	}
	return "…"
}

func (s Style) dot() string {
	if s.ASCII {
		return "*"
	}
	return "●"
}

// sessionColor is the color of a session's dot and name.
func sessionColor(id string) string {
	if id == "" || id == "anonymous" {
		return sgrDim
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return sessionColors[int(h.Sum32()%6)]
}

// cellWidth is how many columns r takes in a terminal.
func cellWidth(r rune) int {
	if r < 32 || r == 0x7f {
		return 0
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	case width.EastAsianAmbiguous, width.EastAsianHalfwidth, width.EastAsianNarrow, width.Neutral:
	}
	return 1
}

func textWidth(s string) int {
	n := 0
	for _, r := range s {
		n += cellWidth(r)
	}
	return n
}

// fit cuts s to w columns, ending with ell when it cuts.
func fit(s string, w int, ell string) string {
	if textWidth(s) <= w {
		return s
	}
	return cutTo(s, w, ell)
}

// cutTo keeps what fits in w columns with ell after it, and adds ell even
// when s itself would fit.
func cutTo(s string, w int, ell string) string {
	keep := w - textWidth(ell)
	var b strings.Builder
	n := 0
	for _, r := range s {
		c := cellWidth(r)
		if n+c > keep {
			break
		}
		b.WriteRune(r)
		n += c
	}
	return b.String() + ell
}

// tail keeps the last columns of s that fit in w, starting with ell when
// it cuts.
func tail(s string, w int, ell string) string {
	if textWidth(s) <= w {
		return s
	}
	keep := w - textWidth(ell)
	rs := []rune(s)
	n, i := 0, len(rs)
	for i > 0 && n+cellWidth(rs[i-1]) <= keep {
		i--
		n += cellWidth(rs[i])
	}
	return ell + string(rs[i:])
}

// wrap breaks text into lines of at most w columns, at spaces, else after
// the last "/" that fits, else anywhere. Past maxLines, the last line
// ends with ell.
func wrap(text string, w, maxLines int, ell string) []string {
	var out []string
	rest := []rune(text)
	for len(rest) > 0 {
		if textWidth(string(rest)) <= w {
			out = append(out, string(rest))
			break
		}
		// end is the most runes that fit.
		end, n := 0, 0
		for end < len(rest) && n+cellWidth(rest[end]) <= w {
			n += cellWidth(rest[end])
			end++
		}
		cut, skip := end, 0
		if i := lastIndex(rest[:end+1], ' '); i > 0 {
			cut, skip = i, 1
		} else if i := lastIndex(rest[:end], '/'); i > 0 {
			cut = i + 1
		}
		out = append(out, string(rest[:cut]))
		rest = rest[cut+skip:]
	}
	if len(out) > maxLines {
		out = out[:maxLines]
		last := out[maxLines-1]
		if textWidth(last)+textWidth(ell) <= w {
			out[maxLines-1] = last + ell
		} else {
			out[maxLines-1] = cutTo(last, w, ell)
		}
	}
	return out
}

func lastIndex(rs []rune, r rune) int {
	for i := len(rs) - 1; i >= 0; i-- {
		if rs[i] == r {
			return i
		}
	}
	return -1
}

// countdown formats the time left as m:ss.
func countdown(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	s := int(d.Round(time.Second) / time.Second)
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}

// countdownColor is green, yellow under 30s, and red under 10s.
func countdownColor(d time.Duration) string {
	switch {
	case d < 10*time.Second:
		return sgrBold + ";" + sgrRed
	case d < 30*time.Second:
		return sgrYellow
	}
	return sgrGreen
}

// outcome is how a prompt left the terminal, for its history entry.
type outcome int

const (
	outAllowedOnce outcome = iota
	outAllowedSession
	outClaimAdded
	outDenied
	outDeniedSession
	outDeclined
	outExpired
	outExpiredUnshown
	outElsewhere
	outAnswered
	outLeftPending
	outReplaced
	outWithdrawn
	outNotSettled
)

type outcomeLook struct {
	code, ascii string
	color       string
	// dim dims the whole entry, for an outcome not decided here.
	dim bool
}

var outcomeLooks = map[outcome]outcomeLook{
	outAllowedOnce:    {"✔ ", "+ ", sgrGreen, false},
	outAllowedSession: {"✔*", "+*", sgrGreen, false},
	outClaimAdded:     {"✔+", "++", sgrGreen, false},
	outDenied:         {"✘ ", "- ", sgrRed, false},
	outDeniedSession:  {"✘*", "-*", sgrRed, false},
	outDeclined:       {"✘ ", "- ", sgrRed, false},
	outExpired:        {"◷ ", "t ", sgrYellow, false},
	outExpiredUnshown: {"◷·", "t.", sgrYellow, false},
	outElsewhere:      {"↗ ", "> ", sgrDim, true},
	outAnswered:       {"✎ ", "= ", sgrDim, true},
	outLeftPending:    {"… ", ". ", sgrDim, true},
	outReplaced:       {"↺ ", "~ ", sgrDim, true},
	outWithdrawn:      {"⊘ ", "/ ", sgrDim, true},
	outNotSettled:     {"! ", "! ", sgrRed, false},
}

// legend explains the history codes. It breaks only between entries.
func (s Style) legend(w int) string {
	items := []string{"✔ allow", "✘ deny", "* for session", "+ claim added", "◷ expired", "↗ elsewhere", "✎ answered"}
	if s.ASCII {
		items = []string{"+ allow", "- deny", "* for session", "+ claim added", "t expired", "> elsewhere", "= answered"}
	}
	var lines []string
	line := ""
	for _, it := range items {
		if line != "" && textWidth(line)+2+textWidth(it) > w {
			lines = append(lines, s.paint(sgrDim, line))
			line = ""
		}
		if line != "" {
			line += "  "
		}
		line += it
	}
	return strings.Join(append(lines, s.paint(sgrDim, line)), "\n")
}

// verdictOutcome maps an EventSettled verdict, or Vanished's, to an
// outcome. unshown marks a prompt that never showed here.
func verdictOutcome(verdict string, unshown bool) outcome {
	switch verdict {
	case "allowed":
		return outAllowedOnce
	case "denied":
		return outDenied
	case prompt.OutcomeAnswered:
		return outAnswered
	case prompt.OutcomeDeclined:
		return outDeclined
	case prompt.OutcomeExpired:
		if unshown {
			return outExpiredUnshown
		}
		return outExpired
	case prompt.OutcomeWithdrawn:
		return outWithdrawn
	case "replaced":
		return outReplaced
	}
	return outElsewhere
}

// answerOutcome is the outcome of an answer given here.
func answerOutcome(k prompt.Kind, a prompt.Answer) outcome {
	switch {
	case !k.IsChoice():
		return outAnswered
	case a.Allow && a.Remember && k == prompt.KindClaim:
		return outClaimAdded
	case a.Allow && a.Remember:
		return outAllowedSession
	case a.Allow:
		return outAllowedOnce
	case a.Remember:
		return outDeniedSession
	}
	return outDenied
}

// History columns: "HH:MM:SS", the code, and the session, padded.
const (
	historySession = 16
	historyPrefix  = 8 + 1 + 2 + 2 + historySession + 2
	historyMinText = 40
	historyLines   = 3
)

// history renders the entry for p. note is added after the detail, such
// as the reason an answer was not settled.
func (s Style) history(p prompt.Pending, o outcome, at time.Time, note string) string {
	look := outcomeLooks[o]
	code := look.code
	if s.ASCII {
		code = look.ascii
	}
	ell := s.ellipsis()
	// The session column: "● name/profile", or the source for a prompt
	// that has no session.
	var who, whoPainted string
	name := p.SessionLabel
	if name == "" {
		name = p.SessionID
	}
	if name == "" {
		who = fit(approval.Display(p.Source, 200), historySession, ell)
		whoPainted = s.paint(sgrDim, who)
	} else {
		head := s.dot() + " " + approval.Display(name, 200)
		prof := ""
		if p.Profile != "" {
			prof = "/" + approval.Display(p.Profile, 200)
		}
		switch {
		case textWidth(head) >= historySession:
			head, prof = fit(head, historySession, ell), ""
		case textWidth(head+prof) > historySession:
			prof = fit(prof, historySession-textWidth(head), ell)
		}
		who = head + prof
		whoPainted = s.paint(sessionColor(p.SessionID), head) + s.paint(sgrDim, prof)
	}
	detail := approval.Display(p.Message, 2000)
	claimed := o == outClaimAdded && p.Claim != nil
	if claimed {
		detail = approval.Display(p.Claim.Type, 200) + "=" + approval.Display(p.Claim.Value, 2000)
	}
	if note != "" {
		detail += " (" + approval.Display(note, 300) + ")"
	}
	paintDetail := func(line string) string {
		if look.dim {
			return s.paint(sgrDim, line)
		}
		if claimed {
			if i := strings.Index(line, "="); i >= 0 {
				return line[:i+1] + s.paint(sgrYellow, line[i+1:])
			}
			return s.paint(sgrYellow, line)
		}
		return line
	}
	codeColor := look.color
	head := s.paint(sgrDim, at.Format("15:04:05")) + " " + s.paint(codeColor, code) + "  "
	if look.dim {
		head = s.paint(sgrDim, at.Format("15:04:05")+" "+code+"  ")
		whoPainted = s.paint(sgrDim, who)
	}
	w := s.width()
	var b strings.Builder
	if w-historyPrefix < historyMinText {
		b.WriteString(head + whoPainted)
		for _, l := range wrap(detail, w-4, historyLines, ell) {
			b.WriteString("\n    " + paintDetail(l))
		}
		return b.String()
	}
	for i, l := range wrap(detail, w-historyPrefix, historyLines, ell) {
		if i == 0 {
			b.WriteString(head + whoPainted + strings.Repeat(" ", historySession-textWidth(who)) + "  " + paintDetail(l))
			continue
		}
		b.WriteString("\n" + strings.Repeat(" ", historyPrefix) + paintDetail(l))
	}
	return b.String()
}

// kindLook is the badge and title word for a prompt kind.
func kindLook(k prompt.Kind) (label, color, word string) {
	switch k {
	case prompt.KindConfirm:
		return "APPROVAL", "1;30;43", "approve"
	case prompt.KindClaim:
		return "CLAIM", "1;30;45", "claim"
	case prompt.KindText, prompt.KindSecret:
	}
	return "INPUT", "1;30;46", "input"
}

// header renders the lines above a prompt's input line. queued counts
// the prompts waiting behind it.
func (s Style) header(p prompt.Pending, queued int) string {
	d := approval.Display
	label, color, _ := kindLook(p.Kind)
	badge := "=== " + label
	if s.Color {
		badge = s.paint(color, " "+label+" ")
	}
	session := p.SessionLabel
	if session == "" {
		session = p.SessionID
	}
	var b strings.Builder
	b.WriteString("\n" + badge + " " + s.paint(sgrDim, "["+p.ID+"]"))
	field := func(name, value, code string) {
		if value != "" {
			b.WriteString(" " + s.paint(sgrDim, name+"=") + s.paint(code, value))
		}
	}
	if session != "" {
		field("session", s.dot()+" "+d(session, 60), sessionColor(p.SessionID))
	}
	field("profile", d(p.Profile, 60), sgrBlue)
	b.WriteString(" " + s.paint(sgrDim, "source=") + d(p.Source, 60))
	if queued > 0 {
		b.WriteString("  " + s.paint(sgrDim, fmt.Sprintf("+%d queued", queued)))
	}
	b.WriteString("\n  " + s.paint(sgrBold, d(p.Message, 300)) + "\n")
	if p.Detail != "" {
		b.WriteString("  " + s.paint(sgrDim, "request:") + " " + d(p.Detail, 300) + "\n")
	}
	b.WriteString(approval.OriginLine(p, "  "))
	if p.Kind == prompt.KindClaim {
		b.WriteString(approval.ClaimLines(p, "  "))
	}
	return b.String()
}

// hints are the full and short choices shown on the input line.
func hints(k prompt.Kind, exitOnInterrupt bool) (full, short string) {
	switch k {
	case prompt.KindConfirm:
		return "y=allow s=allow session n=deny d=deny session", "y s n d"
	case prompt.KindClaim:
		return "y=allow once s=add claim n=deny", "y s n"
	case prompt.KindText, prompt.KindSecret:
	}
	if exitOnInterrupt {
		return "empty declines, Ctrl-C leaves pending", ""
	}
	return "empty or Ctrl-C declines", ""
}

// inputLine renders the input line: a countdown, the choices, and what was
// typed, fit to one row of w columns.
func (s Style) inputLine(p prompt.Pending, left time.Duration, typed string, exitOnInterrupt bool, w int) string {
	full, short := hints(p.Kind, exitOnInterrupt)
	cd, cdPainted := "", ""
	if !p.Expires.IsZero() {
		cd = "[" + countdown(left) + "] "
		cdPainted = s.paint(countdownColor(left), "["+countdown(left)+"]") + " "
	}
	hint := full
	build := func(h string) (string, string) {
		plain := "  " + cd + h + " > "
		if h == "" {
			plain = "  " + cd + "> "
		}
		painted := "  " + cdPainted + strings.TrimPrefix(plain, "  "+cd)
		return plain, painted
	}
	plain, painted := build(hint)
	if textWidth(plain)+textWidth(typed)+1 > w {
		plain, painted = build(short)
	}
	return painted + tail(typed, max(w-1-textWidth(plain), 1), s.ellipsis())
}

// title is the terminal title for what the terminal shows now.
func (s Style) title(showing *prompt.Pending, pending int, left time.Duration, down bool) string {
	switch {
	case down && s.ASCII:
		return "! bouncer: reconnecting"
	case down:
		return "⚠ bouncer: reconnecting"
	case showing == nil:
		return "bouncer: watching"
	}
	_, _, word := kindLook(showing.Kind)
	count := ""
	if pending > 1 {
		count = fmt.Sprintf("(%d) ", pending)
	}
	timer := ""
	if !showing.Expires.IsZero() {
		timer = countdown(left) + " "
		if !s.ASCII {
			timer = "⏳ " + timer
		}
	}
	sep := "·"
	if s.ASCII {
		sep = "-"
	}
	return count + timer + word + " " + sep + " bouncer"
}

// Terminal control sequences for the title and the input line.
const (
	titlePush = "\x1b[22;0t"
	titlePop  = "\x1b[23;0t"
	eraseLine = "\r\x1b[K"
	bell      = "\a"
)

func setTitle(t string) string { return "\x1b]2;" + t + "\a" }
