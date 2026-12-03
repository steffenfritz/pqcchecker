package openssh

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"path"
	"strings"
)

// aliases maps old keyword names to current ones.
var aliases = map[string]string{"pubkeyacceptedkeytypes": "pubkeyacceptedalgorithms"}

func keyword(s string) string {
	s = strings.ToLower(s)
	if a, ok := aliases[s]; ok {
		return a
	}
	return s
}

// parseKV parses `sshd -T` / `ssh -G` output ("keyword value" lines) into
// keyword -> values. Comma-separated lists are split, and repeated
// keywords (e.g. hostkey) accumulate.
func parseKV(out []byte) map[string][]string {
	m := map[string][]string{}
	for line := range strings.Lines(string(out)) {
		kw, val, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		k := keyword(kw)
		m[k] = append(m[k], strings.Split(strings.TrimSpace(val), ",")...)
	}
	return m
}

// parseList parses `ssh -Q` output (one name per line) into a set.
func parseList(out []byte) map[string]bool {
	m := map[string]bool{}
	for line := range strings.Lines(string(out)) {
		if s := strings.TrimSpace(line); s != "" {
			m[s] = true
		}
	}
	return m
}

// directive is the first value of a keyword in a config file.
type directive struct {
	values []string
	file   string // FS path
	line   int
}

// fileProblem is a config file that could not be read.
type fileProblem struct {
	path string
	err  error
}

var errIncludeDepth = errors.New("Include nested too deeply") //nolint:staticcheck // ST1005: "Include" is the sshd_config keyword

const maxIncludeDepth = 16

// configFile is a top-level config file and the directory its relative
// Include paths resolve against.
type configFile struct{ path, base string }

// scanConfig records the first value of each keyword in the global section
// of the given files, in order, following Include. The global section ends
// at the first Match, or for the client at the first Host whose patterns are
// not all "*". Conditional settings are deliberately not evaluated.
func scanConfig(fsys fs.FS, files []configFile, client bool) (map[string]directive, []fileProblem) {
	s := &scanner{fsys: fsys, client: client, found: map[string]directive{}}
	for _, f := range files {
		s.base, s.stop = f.base, false
		s.file(f.path, 0)
	}
	return s.found, s.problems
}

type scanner struct {
	fsys     fs.FS
	base     string
	client   bool
	stop     bool
	found    map[string]directive
	problems []fileProblem
}

func (s *scanner) file(p string, depth int) {
	if depth > maxIncludeDepth {
		s.problems = append(s.problems, fileProblem{p, errIncludeDepth})
		return
	}
	data, err := readFile(s.fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return // a missing config file means no settings
	}
	if err != nil {
		s.problems = append(s.problems, fileProblem{p, err})
		return
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		kw, val := splitDirective(line)
		switch k := keyword(kw); {
		case k == "" || s.stop:
		case k == "match":
			s.stop = true
		case k == "host" && s.client:
			for pat := range strings.FieldsSeq(val) {
				if pat != "*" {
					s.stop = true
				}
			}
		case k == "include":
			for pat := range strings.FieldsSeq(val) {
				if !strings.HasPrefix(pat, "/") {
					pat = path.Join("/", s.base, pat)
				}
				matches, _ := fs.Glob(s.fsys, strings.TrimPrefix(pat, "/"))
				for _, m := range matches { // fs.Glob returns lexical order, like OpenSSH
					s.file(m, depth+1)
				}
			}
		default:
			if _, seen := s.found[k]; !seen {
				s.found[k] = directive{values: strings.Split(val, ","), file: p, line: n}
			}
		}
	}
}

// maxFileSize limits every file the checker reads. Config and key files are
// far smaller; a larger file is not one of them.
const maxFileSize = 1 << 20

var errNotRegular = errors.New("not a regular file")

// readFile reads a regular file of at most maxFileSize bytes. It checks the
// type before opening, because opening a FIFO blocks, and reading a device
// like /dev/zero never ends.
func readFile(fsys fs.FS, p string) ([]byte, error) {
	fi, err := fs.Stat(fsys, p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	if fi.Size() > maxFileSize {
		return nil, fmt.Errorf("larger than %d bytes", maxFileSize)
	}
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err == nil && len(data) > maxFileSize {
		err = fmt.Errorf("larger than %d bytes", maxFileSize)
	}
	return data, err
}

// splitDirective splits "Keyword value" or "Keyword=value". Comments and
// blank lines yield an empty keyword.
func splitDirective(line string) (kw, val string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", ""
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return line, ""
	}
	kw, rest := line[:i], strings.TrimLeft(line[i:], " \t")
	if r, ok := strings.CutPrefix(rest, "="); ok {
		rest = strings.TrimLeft(r, " \t")
	}
	return kw, rest
}

// pubKey is a parsed public key. It deliberately has no field for the
// comment, options or key data.
type pubKey struct {
	typ  string
	bits int // 0 if not applicable
}

// parsePubKey parses a .pub or authorized_keys line: [options] type base64
// [comment]. The type is taken from inside the key blob, so a wrong label
// in the text is not trusted.
func parsePubKey(line string) (pubKey, bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return pubKey{}, false
	}
	toks := tokenize(line)
	for i := 0; i+1 < len(toks); i++ {
		blob, err := base64.StdEncoding.DecodeString(toks[i+1])
		if err != nil {
			continue
		}
		typ, rest, ok := readString(blob)
		if !ok || string(typ) != toks[i] {
			continue
		}
		return pubKey{typ: toks[i], bits: keyBits(toks[i], rest)}, true
	}
	return pubKey{}, false
}

// tokenize splits on whitespace outside double quotes, as authorized_keys
// options like command="a b" need.
func tokenize(s string) []string {
	var toks []string
	var cur strings.Builder
	quoted := false
	for _, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
			cur.WriteRune(r)
		case (r == ' ' || r == '\t') && !quoted:
			if cur.Len() > 0 {
				toks = append(toks, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		toks = append(toks, cur.String())
	}
	return toks
}

// keyBits returns the key size in bits. rest is the blob after the type.
func keyBits(typ string, rest []byte) int {
	if strings.Contains(typ, "-cert-") {
		_, rest, _ = readString(rest) // skip the certificate nonce
	}
	switch {
	case strings.Contains(typ, "mldsa"):
		return 0
	case strings.HasPrefix(typ, "ssh-rsa"):
		_, rest, _ = readString(rest) // e
		n, _, _ := readString(rest)
		return new(big.Int).SetBytes(n).BitLen()
	case strings.HasPrefix(typ, "ssh-dss"):
		p, _, _ := readString(rest)
		return new(big.Int).SetBytes(p).BitLen()
	case strings.Contains(typ, "nistp256"):
		return 256
	case strings.Contains(typ, "nistp384"):
		return 384
	case strings.Contains(typ, "nistp521"):
		return 521
	case strings.Contains(typ, "ed25519"):
		return 256
	}
	return 0
}

// readString reads an SSH wire-format string (uint32 length + bytes).
func readString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, b, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, b, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// firstLine returns the first non-empty line of b, for error reasons.
func firstLine(b []byte) string {
	for line := range strings.Lines(string(bytes.TrimSpace(b))) {
		return strings.TrimSpace(line)
	}
	return ""
}
