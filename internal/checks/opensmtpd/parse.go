package opensmtpd

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

// The lexer follows yylex/lgetc of usr.sbin/smtpd/parse.y 1.303 (design
// D1). Only the four directives the checker rates are interpreted.

// token is one lexical token. Quoted strings are never keywords; punct
// tokens are single characters such as "{" or "<", never STRINGs.
type token struct {
	s      string
	quoted bool
	punct  bool
}

// pos is where a statement starts.
type pos struct {
	file string // FS path
	line int
}

// problem is a line the checker cannot interpret.
type problem struct {
	pos
	msg string
}

// fileProblem is a configuration file that could not be read.
type fileProblem struct {
	path string
	err  error
}

// pki holds what the checker needs of a pki entry. The key file is never
// recorded, so it cannot be opened by mistake.
type pki struct {
	cert, dhe string // dhe "" = none
}

type listener struct {
	pos
	iface, port        string
	mode               string // "", "tls", "tls-require" or "smtps"
	pkis               []string
	ciphers, protocols string // "" = not set
}

type relay struct {
	pos
	name               string
	host               string // URL, "<table>" for a table, "" for MX delivery
	tls                bool   // `tls` or `tls no-verify`
	pki                string
	ciphers, protocols string
}

type config struct {
	pkis      map[string]*pki // by lowercased name, as parse.y stores them; references are not lowercased
	ciphers   string          // `smtp ciphers`; "" = not set
	ciphersAt pos             // where `smtp ciphers` is set
	listeners []listener
	relays    []relay
	problems  []problem
	errs      []fileProblem
	macros    map[string]string
}

const maxIncludeDepth = 16

// keywords of parse.y. A word in this list is not a STRING, which decides
// whether an optional argument is present.
var keywords = map[string]bool{}

func init() {
	for k := range strings.FieldsSeq(`action admd alias any auth auth-optional backup bounce bypass ca cert
		chain chroot ciphers commit compression connect data data-line dhe disconnect domain ehlo encryption
		expand-only fcrdns filter for forward-only from group helo helo-src host hostname hostnames include
		inet4 inet6 junk key limit listen lmtp local mail-from maildir mask-src masquerade match max-deferred
		max-message-size mbox mda mta mx no-dsn no-verify noop on phase pki port proc proc-exec protocols
		proxy-v2 queue quit rcpt-to rdns received-auth recipient regex reject relay report rewrite rset
		scheduler senders smtp smtp-in smtp-out smtps socket src srs sub-addr-delim table tag tagged tls
		tls-require ttl user userbase verify virtual warn-interval wrapper`) {
		keywords[k] = true
	}
}

// parseConfig reads smtpd.conf at the FS path p and its includes.
func parseConfig(fsys fs.FS, p string) *config {
	c := &config{pkis: map[string]*pki{}, macros: map[string]string{}}
	c.file(fsys, p, 0)
	return c
}

func (c *config) file(fsys fs.FS, p string, depth int) {
	data, err := sysenv.ReadFile(fsys, p)
	if err != nil {
		c.errs = append(c.errs, fileProblem{p, err})
		return
	}
	l := &lexer{src: data, file: p, line: 1, macros: c.macros}
	for {
		st, msg, more := l.statement()
		switch {
		case msg != "":
			c.problems = append(c.problems, problem{st.pos, msg})
		case len(st.toks) > 0:
			c.statement(fsys, st, depth)
		}
		if !more {
			return
		}
	}
}

func kw(t token, s string) bool { return !t.quoted && t.s == s }

// isString is a STRING in parse.y terms: quoted, or a word that is no keyword.
func isString(t token) bool { return t.quoted || !t.punct && !keywords[t.s] }

func (c *config) statement(fsys fs.FS, st stmt, depth int) {
	t := st.toks
	switch {
	case len(t) == 3 && kw(t[1], "=") && isString(t[0]):
		c.macros[t[0].s] = t[2].s
	case kw(t[0], "include"):
		switch {
		case len(t) != 2:
			c.problem(st, "cannot interpret include")
		case !strings.HasPrefix(t[1].s, "/"):
			c.problem(st, "include path is not absolute: "+t[1].s)
		case depth >= maxIncludeDepth:
			c.problem(st, "include nested too deeply: "+t[1].s)
		default:
			c.file(fsys, strings.TrimPrefix(path.Clean(t[1].s), "/"), depth+1)
		}
	case kw(t[0], "pki"):
		c.pki(st)
	case kw(t[0], "smtp") && len(t) > 1 && kw(t[1], "ciphers"):
		if len(t) != 3 {
			c.problem(st, "cannot interpret smtp ciphers")
			return
		}
		c.ciphers, c.ciphersAt = t[2].s, st.pos
	case kw(t[0], "listen"):
		c.listen(st)
	case kw(t[0], "action") && len(t) > 2 && kw(t[2], "relay"):
		c.relay(st)
	}
}

func (c *config) problem(st stmt, msg string) {
	c.problems = append(c.problems, problem{st.pos, msg})
}

func (c *config) pki(st stmt) {
	t := st.toks
	if len(t) < 2 || !isString(t[1]) || len(t)%2 != 0 {
		c.problem(st, "cannot interpret pki")
		return
	}
	name := strings.ToLower(t[1].s)
	p := c.pkis[name]
	if p == nil {
		p = &pki{}
		c.pkis[name] = p
	}
	for i := 2; i < len(t); i += 2 {
		switch v := t[i+1].s; {
		case kw(t[i], "cert"):
			p.cert = v
		case kw(t[i], "key"):
		case kw(t[i], "dhe"):
			p.dhe = strings.ToLower(v)
		default:
			c.problem(st, fmt.Sprintf("unknown pki option %q", t[i].s))
			return
		}
	}
}

// args walks the options of one statement.
type args struct {
	toks []token
	i    int
}

func (a *args) done() bool { return a.i >= len(a.toks) }
func (a *args) next() token {
	t := a.toks[a.i]
	a.i++
	return t
}

// value returns the next token as a STRING argument, which, as in the
// grammar, must not be a keyword.
func (a *args) value() (string, bool) {
	if a.done() || !isString(a.toks[a.i]) {
		return "", false
	}
	return a.next().s, true
}

// optional consumes the next token if it is the keyword s.
func (a *args) optional(s string) bool {
	if !a.done() && kw(a.toks[a.i], s) {
		a.i++
		return true
	}
	return false
}

// optString consumes the next token if it is a STRING.
func (a *args) optString() {
	if !a.done() && isString(a.toks[a.i]) {
		a.i++
	}
}

// table reads a table argument: "<name>" or a literal STRING.
func (a *args) table() (string, bool) {
	t := a.toks[a.i:]
	switch {
	case len(t) >= 3 && kw(t[0], "<") && kw(t[2], ">"):
		a.i += 3
		return "<" + t[1].s + ">", true
	case len(t) >= 1 && isString(t[0]):
		a.i++
		return t[0].s, true
	}
	return "", false
}

// filter consumes the argument of `filter`: a name, a chain "{ a, b }"
// (which may span lines) or nothing.
func (a *args) filter() bool {
	if a.done() || !kw(a.toks[a.i], "{") {
		a.optString()
		return true
	}
	for a.i++; !a.done(); {
		if kw(a.next(), "}") {
			return true
		}
	}
	return false
}

// optTable consumes a table argument if one follows.
func (a *args) optTable() {
	if !a.done() && (kw(a.toks[a.i], "<") || isString(a.toks[a.i])) {
		a.table()
	}
}

func (c *config) listen(st stmt) {
	if len(st.toks) < 3 || !kw(st.toks[1], "on") {
		c.problem(st, "cannot interpret listen")
		return
	}
	if kw(st.toks[2], "socket") {
		return // local socket, no TLS options
	}
	l := listener{pos: st.pos, iface: st.toks[2].s}
	a := &args{toks: st.toks, i: 3}
	for !a.done() {
		t := a.next()
		ok := true
		switch {
		case kw(t, "inet4"), kw(t, "inet6"), kw(t, "mask-src"), kw(t, "received-auth"), kw(t, "no-dsn"), kw(t, "proxy-v2"):
		case kw(t, "port"):
			if a.optional("smtp") || a.optional("smtps") {
				l.port = a.toks[a.i-1].s
				break
			}
			l.port, ok = a.value()
		case kw(t, "tag"), kw(t, "hostname"), kw(t, "ca"):
			_, ok = a.value()
		case kw(t, "ciphers"):
			l.ciphers, ok = a.value()
		case kw(t, "protocols"):
			l.protocols, ok = a.value()
		case kw(t, "pki"):
			// Looked up as written in the lowercased pki names, as
			// config_listener does, so "pki MAIL" never matches.
			var p string
			p, ok = a.value()
			l.pkis = append(l.pkis, p)
		case kw(t, "smtps"), kw(t, "tls-require"):
			l.mode = t.s
			a.optional("verify")
		case kw(t, "tls"):
			l.mode = t.s
		case kw(t, "filter"):
			ok = a.filter()
		case kw(t, "auth"), kw(t, "auth-optional"):
			a.optTable()
		case kw(t, "hostnames"):
			_, ok = a.table()
		case kw(t, "senders"):
			_, ok = a.table()
			a.optional("masquerade")
		default:
			c.problem(st, fmt.Sprintf("unknown listen option %q; listener not rated", t.s))
			return
		}
		if !ok {
			c.problem(st, fmt.Sprintf("missing or invalid argument for listen option %q; listener not rated", t.s))
			return
		}
	}
	// config_listener resolves pki names while parsing, so a pki defined
	// further down makes smtpd exit.
	for _, p := range l.pkis {
		if c.pkis[p] == nil {
			c.problem(st, "pki "+p+" not defined before this listener: smtpd refuses this configuration; listener not rated")
			return
		}
	}
	c.listeners = append(c.listeners, l)
}

func (c *config) relay(st stmt) {
	r := relay{pos: st.pos, name: st.toks[1].s}
	a := &args{toks: st.toks, i: 3}
	for !a.done() {
		t := a.next()
		ok := true
		switch {
		case kw(t, "srs"):
		case kw(t, "helo"), kw(t, "ca"), kw(t, "mail-from"), kw(t, "ttl"):
			_, ok = a.value()
		case kw(t, "pki"):
			r.pki, ok = a.value() // looked up as written, as in mta.c
		case kw(t, "ciphers"):
			r.ciphers, ok = a.value()
		case kw(t, "protocols"):
			r.protocols, ok = a.value()
		case kw(t, "helo-src"), kw(t, "src"), kw(t, "auth"), kw(t, "domain"):
			_, ok = a.table()
		case kw(t, "host"):
			r.host, ok = a.table()
		case kw(t, "backup"):
			if a.optional("mx") {
				_, ok = a.value()
			}
		case kw(t, "tls"):
			r.tls = true
			a.optional("no-verify")
		case kw(t, "filter"):
			ok = a.filter()
		default:
			c.problem(st, fmt.Sprintf("unknown relay option %q; relay not rated", t.s))
			return
		}
		if !ok {
			c.problem(st, fmt.Sprintf("missing or invalid argument for relay option %q; relay not rated", t.s))
			return
		}
	}
	c.relays = append(c.relays, r)
}

// stmt is one newline-terminated statement.
type stmt struct {
	pos
	toks []token
}

type lexer struct {
	src    []byte
	i      int
	expEnd int // src[:expEnd] past an expansion point is not expanded again
	file   string
	line   int
	macros map[string]string
}

const eof = -1

// getc reads one character outside quotes: a backslash drops itself and
// escapes the next character; backslash-newline joins lines.
func (l *lexer) getc() int {
	for {
		if l.i >= len(l.src) {
			return eof
		}
		c := l.src[l.i]
		l.i++
		if c != '\\' {
			return int(c)
		}
		if l.i >= len(l.src) {
			return eof
		}
		next := l.src[l.i]
		l.i++
		if next != '\n' {
			return int(next)
		}
		l.line++
	}
}

func (l *lexer) unget() { l.i-- }

// statement returns the next statement. msg is set when the statement
// could not be lexed; more is false at the end of the file. Newlines
// inside braces do not end a statement (optnl in the grammar).
func (l *lexer) statement() (st stmt, msg string, more bool) {
	st.pos = pos{l.file, l.line}
	depth := 0
	for {
		t, c, err := l.token()
		switch {
		case err != nil:
			l.skipLine()
			return st, err.Error(), l.i < len(l.src)
		case c == '\n' && depth > 0:
			l.line++
			continue
		case c == '\n':
			l.line++
			return st, "", true
		case c == eof:
			return st, "", false
		}
		if len(st.toks) == 0 {
			st.line = l.line
		}
		switch {
		case kw(t, "{"):
			depth++
		case kw(t, "}") && depth > 0:
			depth--
		}
		st.toks = append(st.toks, t)
	}
}

func (l *lexer) skipLine() {
	for {
		switch l.getc() {
		case '\n':
			l.line++
			return
		case eof:
			return
		}
	}
}

// token returns the next token, or c = '\n' or eof at the end of a
// statement.
func (l *lexer) token() (token, int, error) {
	for {
		c := l.getc()
		for c == ' ' || c == '\t' {
			c = l.getc()
		}
		if c == '#' {
			for c != '\n' && c != eof {
				c = l.getc()
			}
		}
		switch {
		case c == '\n' || c == eof:
			return token{}, c, nil
		case c == '$' && l.i > l.expEnd:
			if err := l.expand(); err != nil {
				return token{}, 0, err
			}
			continue
		case c == '"' || c == '\'':
			s, err := l.quoted(byte(c))
			return token{s: s, quoted: true}, 0, err
		case isAlnum(c) || c == ':' || c == '_':
			var b strings.Builder
			b.WriteByte(byte(c))
			for {
				c = l.getc()
				if c == eof || !inWord(c) {
					break
				}
				b.WriteByte(byte(c))
			}
			if c != eof {
				l.unget()
			}
			return token{s: b.String()}, 0, nil
		default:
			return token{s: string(rune(c)), punct: true}, 0, nil
		}
	}
}

// expand replaces $name by the macro value, which is lexed again.
func (l *lexer) expand() error {
	start := l.i
	for l.i < len(l.src) && (isAlnum(int(l.src[l.i])) || l.src[l.i] == '_') {
		l.i++
	}
	name := string(l.src[start:l.i])
	val, ok := l.macros[name]
	if !ok {
		return fmt.Errorf("macro %q not defined", name)
	}
	rest := l.src[l.i:]
	src := make([]byte, 0, start-1+len(val)+len(rest))
	src = append(append(append(src, l.src[:start-1]...), val...), rest...)
	l.src, l.i = src, start-1
	l.expEnd = l.i + len(val)
	return nil
}

// quoted reads a quoted string after the opening quote q.
func (l *lexer) quoted(q byte) (string, error) {
	var b strings.Builder
	for {
		if l.i >= len(l.src) {
			return "", errors.New("unterminated quoted string")
		}
		c := l.src[l.i]
		l.i++
		switch {
		case c == '\n':
			l.line++
			continue
		case c == '\\' && l.i < len(l.src):
			next := l.src[l.i]
			switch next {
			case q, ' ', '\t':
				c = next
				l.i++
			case '\n':
				l.i++
				l.line++
				continue
			}
		case c == q:
			return b.String(), nil
		case c == 0:
			return "", errors.New("syntax error")
		}
		b.WriteByte(c)
	}
}

func isAlnum(c int) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// inWord is allowed_in_string of parse.y.
func inWord(c int) bool {
	if isAlnum(c) {
		return true
	}
	return c > ' ' && c < 0x7f && !strings.ContainsRune("(){}<>!=#,", rune(c))
}
