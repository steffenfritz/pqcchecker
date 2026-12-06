package openssh

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/steffenfritz/pqcchecker/internal/checks"
	"github.com/steffenfritz/pqcchecker/internal/rules"
	"github.com/steffenfritz/pqcchecker/internal/sysenv"
)

// Checker is the OpenSSH checker.
type Checker struct{ env Env }

// New returns a checker that reads the system through env.
func New(env Env) *Checker { return &Checker{env: env} }

func (c *Checker) Name() string { return "ssh" }
func (c *Checker) OS() []string { return []string{"linux", "freebsd", "openbsd", "darwin"} }

// algKeywords are the algorithm lists in `sshd -T` / `ssh -G` output, in
// report order. query is the `ssh -Q` argument on older OpenSSH, which does
// not accept keyword names.
type algKeyword struct {
	kw, name string
	queries  []string // `ssh -Q` fallback queries for older OpenSSH
	ctx      rules.Context
}

var algKeywords = []algKeyword{
	{"kexalgorithms", "KexAlgorithms", []string{"kex"}, rules.SSHKex},
	{"ciphers", "Ciphers", []string{"cipher"}, rules.SSHCipher},
	{"macs", "MACs", []string{"mac"}, rules.SSHMAC},
	{"hostkeyalgorithms", "HostKeyAlgorithms", []string{"key", "sig"}, rules.SSHSig},
	{"pubkeyacceptedalgorithms", "PubkeyAcceptedAlgorithms", []string{"key", "sig"}, rules.SSHSig},
	{"casignaturealgorithms", "CASignatureAlgorithms", []string{"sig"}, rules.SSHSig},
}

// clientHost matches no real Host block, so `ssh -G` shows the defaults
// plus global settings.
const clientHost = "pqcchecker.invalid"

func (c *Checker) Run(ctx context.Context, db *rules.DB, p rules.Profile) []checks.Finding {
	r := &run{ctx: ctx, env: c.env, db: db, profile: p}
	in := locate(c.env.FS)
	r.supported = r.querySupported(in.ssh)
	r.server(in)
	r.client(in)
	r.userKeys()
	return r.out
}

// run holds the state of one checker run.
type run struct {
	ctx       context.Context
	env       Env
	db        *rules.DB
	profile   rules.Profile
	supported map[string]map[string]bool // keyword (or "key") -> names; nil if unknown
	out       []checks.Finding
}

func (r *run) add(f checks.Finding) {
	f.Checker = "ssh"
	if f.Rating == "" {
		f.Rating = rules.Info
	}
	if f.Outcome == "" {
		f.Outcome = checks.OK
	}
	r.out = append(r.out, f)
}

func (r *run) info(component rules.Component, reason string) {
	r.add(checks.Finding{Component: component, Reason: reason})
}

// fileError reports a file that could not be read as skipped.
func (r *run) fileError(fsPath string, err error) {
	reason := err.Error()
	if errors.Is(err, fs.ErrPermission) {
		reason = "permission denied"
	}
	r.add(checks.Finding{Path: "/" + fsPath, Outcome: checks.Skipped, Reason: reason})
}

func (r *run) querySupported(ssh string) map[string]map[string]bool {
	if ssh == "" {
		return nil
	}
	m := map[string]map[string]bool{}
	for _, k := range append(algKeywords, algKeyword{"key", "key", []string{"key"}, rules.SSHKey}) {
		// Newer OpenSSH accepts the keyword name and then includes
		// certificate variants; older versions only know the short queries.
		if out, _, err := r.env.Run(r.ctx, "/"+ssh, "-Q", k.name); err == nil {
			m[k.kw] = parseList(out)
			continue
		}
		m[k.kw] = map[string]bool{}
		for _, q := range k.queries {
			out, _, err := r.env.Run(r.ctx, "/"+ssh, "-Q", q)
			if err != nil {
				return nil
			}
			for name := range parseList(out) {
				m[k.kw][name] = true
			}
		}
	}
	return m
}

func (r *run) isSupported(kw, name string) checks.Tristate {
	switch {
	case r.supported == nil:
		return checks.Unknown
	case r.supported[kw][name]:
		return checks.Yes
	}
	return checks.No
}

// alg reports one algorithm and returns its rule result. Algorithms in an
// effective list are supported by definition (sshd and ssh reject unknown
// names), so `ssh -Q` is consulted only when the effective state is unknown.
func (r *run) alg(kw string, ctx rules.Context, name string, keySize int, reason, fsPath string, line int, configured, effective checks.Tristate) rules.Result {
	supported := checks.Yes
	if effective != checks.Yes {
		supported = r.isSupported(kw, name)
	}
	res := r.db.Lookup(ctx, name, keySize, r.profile)
	comp := res.Component
	if comp == "" {
		comp = rules.Contexts[ctx]
	}
	if res.Reason != "" {
		reason += ": " + res.Reason
	}
	f := checks.Finding{
		Line: line, Component: comp, Algorithm: name, KeySize: keySize,
		Rating: res.Rating, Reason: reason,
		Configured: configured, Supported: supported, Effective: effective,
		Hint: res.Hint, Sources: res.Sources,
	}
	if fsPath != "" {
		f.Path = "/" + fsPath
	}
	r.add(f)
	return res
}

func (r *run) server(in install) {
	if in.sshd == "" {
		r.add(checks.Finding{Outcome: checks.NotFound, Reason: "OpenSSH server (sshd) not found"})
		return
	}
	conf, _ := r.scan([]configFile{{path.Join(in.serverConf, "sshd_config"), in.serverConf}}, false)
	out, stderr, err := r.env.Run(r.ctx, "/"+in.sshd, "-T")
	if err != nil {
		r.add(checks.Finding{
			Path: "/" + in.sshd, Outcome: checks.Skipped,
			Reason: "sshd -T: " + sysenv.Describe(err, stderr) + " (the effective server configuration usually needs root)",
		})
		r.fallback(conf, in)
		return
	}
	eff := parseKV(out)
	r.summary("server", r.effective("server", eff, conf), true)
	var keys []string
	for _, k := range eff["hostkey"] {
		keys = append(keys, strings.TrimPrefix(k, "/")+".pub")
	}
	r.keyFiles("server host key", keys)
}

func (r *run) client(in install) {
	if in.ssh == "" {
		r.add(checks.Finding{Outcome: checks.NotFound, Reason: "OpenSSH client (ssh) not found"})
		return
	}
	var files []configFile
	if r.env.Home != "" {
		dir := path.Join(r.env.Home, ".ssh")
		files = append(files, configFile{path.Join(dir, "config"), dir})
	}
	files = append(files, configFile{path.Join(in.clientConf, "ssh_config"), in.clientConf})
	conf, ids := r.scan(files, true)
	r.identityFiles(ids)
	out, stderr, err := r.env.Run(r.ctx, "/"+in.ssh, "-G", clientHost)
	if err != nil {
		r.add(checks.Finding{Path: "/" + in.ssh, Outcome: checks.Skipped, Reason: "ssh -G: " + sysenv.Describe(err, stderr)})
		r.summary("client", nil, false)
		return
	}
	r.summary("client", r.effective("client", parseKV(out), conf), true)
}

// scan reads the configured state and the client IdentityFile values, and
// reports unreadable files.
func (r *run) scan(files []configFile, client bool) (map[string]directive, []string) {
	conf, ids, problems := scanConfig(r.env.FS, files, client)
	for _, p := range problems {
		r.fileError(p.path, p.err)
	}
	return conf, ids
}

// identityFiles reports the public keys of IdentityFile values outside
// ~/.ssh, which userKeys covers. Private key files are never opened.
func (r *run) identityFiles(values []string) {
	if r.env.Home == "" {
		return
	}
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.Trim(v, `"`)
		for _, pre := range []string{"~/", "%d/"} {
			if rest, ok := strings.CutPrefix(v, pre); ok {
				v = "/" + path.Join(r.env.Home, rest)
			}
		}
		// shortcut: other tokens (%h, ${VAR}) and relative paths are skipped; expand them when users ask for it.
		if !strings.HasPrefix(v, "/") || strings.ContainsAny(v, "%$") {
			continue
		}
		p := strings.TrimPrefix(path.Clean(v), "/")
		if !strings.HasSuffix(p, ".pub") {
			p += ".pub"
		}
		if seen[p] || path.Dir(p) == path.Join(r.env.Home, ".ssh") {
			continue
		}
		seen[p] = true
		if _, err := fs.Stat(r.env.FS, p); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		r.keyFile("user key", p, false)
	}
}

// effective reports the effective algorithm lists and returns the key
// exchange results.
func (r *run) effective(side string, eff map[string][]string, conf map[string]directive) []rules.Result {
	var kex []rules.Result
	for _, k := range algKeywords {
		reason := side + " " + k.name + " (built-in default)"
		configured, file, line := checks.No, "", 0
		if d, ok := conf[k.kw]; ok {
			reason, configured, file, line = side+" "+k.name, checks.Yes, d.file, d.line
		}
		for _, name := range eff[k.kw] {
			res := r.alg(k.kw, k.ctx, name, 0, reason, file, line, configured, checks.Yes)
			if k.ctx == rules.SSHKex {
				kex = append(kex, res)
			}
		}
	}
	return kex
}

// fallback reports the explicitly configured server algorithms when
// `sshd -T` is unavailable.
func (r *run) fallback(conf map[string]directive, in install) {
	var kex []rules.Result
	kexKnown := false
	for _, k := range algKeywords {
		d, ok := conf[k.kw]
		if !ok {
			r.info(rules.Contexts[k.ctx], "server "+k.name+": built-in default; run as root to determine it")
			continue
		}
		names := d.values
		mod := byte(0)
		if len(names) > 0 && names[0] != "" && strings.ContainsRune("+-^", rune(names[0][0])) {
			mod = names[0][0]
			names = append([]string{names[0][1:]}, names[1:]...)
		}
		if mod != '-' {
			for _, name := range names {
				res := r.alg(k.kw, k.ctx, name, 0, "server "+k.name, d.file, d.line, checks.Yes, checks.Unknown)
				if k.ctx == rules.SSHKex {
					kex = append(kex, res)
				}
			}
		}
		if mod != 0 {
			r.info(rules.Contexts[k.ctx], "server "+k.name+": the rest of the list comes from the built-in default; run as root to determine it")
		}
		if k.ctx == rules.SSHKex {
			// A complete explicit list is known. With a modifier, an added
			// PQ method is still known to be offered.
			kexKnown = mod == 0 || slices.ContainsFunc(kex, func(res rules.Result) bool { return res.PQ })
		}
	}
	r.summary("server", kex, kexKnown)
	keys, _ := fs.Glob(r.env.FS, path.Join(in.serverConf, "ssh_host_*_key.pub"))
	r.keyFiles("server host key", keys)
}

// summary reports whether a post-quantum key exchange is offered. Its
// rating is the best rating among the offered methods.
func (r *run) summary(side string, kex []rules.Result, known bool) {
	f := checks.Finding{Component: rules.Kex, Rating: rules.Info, Summary: true}
	if !known || len(kex) == 0 {
		f.Reason = side + ": key exchange list unknown"
		r.add(f)
		return
	}
	pq := false
	for _, res := range kex {
		if rules.Rank[res.Rating] > rules.Rank[f.Rating] {
			f.Rating = res.Rating
		}
		pq = pq || res.PQ
	}
	if pq {
		f.Reason = side + ": post-quantum key exchange offered"
	} else {
		f.Reason = side + ": no post-quantum key exchange offered"
		f.Hint = r.db.Hint("ssh-kex-add-pq", rules.SSHKex)
	}
	r.add(f)
}

// keyFiles reports every key in the given public key files. Only .pub
// files are ever opened.
func (r *run) keyFiles(what string, files []string) {
	for _, f := range files {
		if !strings.HasSuffix(f, ".pub") {
			continue
		}
		r.keyFile(what, f, false)
	}
}

func (r *run) keyFile(what, fsPath string, perLine bool) {
	data, err := sysenv.ReadFile(r.env.FS, fsPath)
	if err != nil {
		r.fileError(fsPath, err)
		return
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		k, ok := parsePubKey(line)
		if !ok {
			continue
		}
		ln := 0
		if perLine {
			ln = n
		}
		r.alg("key", rules.SSHKey, k.typ, k.bits, what, fsPath, ln, checks.Unknown, checks.Unknown)
	}
}

// userKeys reports the invoking user's public keys and authorized_keys.
func (r *run) userKeys() {
	if r.env.Home == "" {
		return
	}
	dir := path.Join(r.env.Home, ".ssh")
	entries, err := fs.ReadDir(r.env.FS, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		r.fileError(dir, err)
		return
	}
	for _, e := range entries {
		name := e.Name()
		switch {
		case name == "authorized_keys":
			r.keyFile("user authorized key", path.Join(dir, name), true)
		case strings.HasSuffix(name, ".pub"):
			r.keyFile("user key", path.Join(dir, name), false)
		}
	}
}
