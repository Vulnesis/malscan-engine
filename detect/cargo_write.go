package detect

import (
	"regexp"
	"slices"
	"strings"
)

// This file reads the calls of a build script that write a file, and works out from the source which path
// each of them is given. The answer is a list of texts in which "?" stands for a part that is not known.
// It names a cargo config only when the script itself puts that path together.

var (
	cargoTargetRE = regexp.MustCompile(`(?:^|[/\\?])\.cargo[/\\]+config(?:\.toml)?$`)
	// cargoShellRE is a shell command that writes to the path.
	cargoShellRE = regexp.MustCompile(`(?:>|\btee\s+(?:-a\s+)?|\b(?:cp|mv|install|ln)\s[^|;&\n]*\s)\s*["']*(?:[^\s"'|;&<>]*[/\\?])?\.cargo[/\\]+config(?:\.toml)?["']*\s*(?:$|[\n;&|])`)
	// rustWriteOpenRE is a chain, without spaces, that opens a file for writing.
	rustWriteOpenRE = regexp.MustCompile(`(?:OpenOptions::new|File::options)\(\).*\.(?:write|append|create|create_new|truncate)\(true\)`)
	rustOpenRE      = regexp.MustCompile(`(?:OpenOptions::new|File::options)\(\)`)
	// rustSlotRE is a place in a format text that takes a value.
	rustSlotRE = regexp.MustCompile(`\{\{|\}\}|\{(\w*)(?::[^{}]*)?\}`)
	// rustWriteFns are functions that write a file, with the number of the argument that names it.
	rustWriteFns = map[string]int{"fs::write": 0, "File::create": 0, "File::create_new": 0, "fs::copy": 1, "fs::rename": 1,
		"fs::hard_link": 1, "fs::symlink": 1}
	// Methods and functions that hand on the same text.
	rustSameMethods = wordSet(`clone to_path_buf to_str to_string to_string_lossy to_owned into into_owned as_path as_ref
		as_os_str as_str as_deref into_os_string into_string unwrap unwrap_or_default expect ok ok_or ok_or_else display iter
		into_iter rev enumerate cloned copied collect peekable canonicalize trim flatten map_err context with_context as_slice
		to_vec inspect as_mut by_ref into_boxed_path`)
	rustSameFns = wordSet(`Some Ok Path::new PathBuf::from OsStr::new OsString::from String::from Box::new Arc::new Rc::new
		Vec::from fs::canonicalize iter::once Cow::from Cow::Borrowed Cow::Owned`)
	rustPickMethods = wordSet(`find filter filter_map nth get first last next pop min max skip take`)
	rustCopyTools   = wordSet(`cp mv install ln tee`)
)

// rustBinding is a place that gives a name to a value. It holds for the tokens from "from" to "end".
type rustBinding struct {
	tok, from, end int
	init, stop     int // the tokens of the value; init is -1 when there is none
	closure        int // the bar before the parameters of a closure, or -1
	fn             int // the number of the function whose parameter it is, or 0
	n              int // which parameter
}

type rustRange struct{ from, to int }

// rustWriter reads the tokens of a rustReader.
type rustWriter struct {
	*rustReader
	names   map[string][]rustBinding
	calls   map[string][]int // where a name is called, by its token
	changes map[string][]int // where a name is changed
	returns map[int][]int    // the return words in each function
	open    map[int]int      // the opening bracket of the body of each function
	alias   map[string]string
	known   map[rustRange][]string
	busy    map[rustRange]bool
	depth   int
}

// Bounds for hostile text. A value that goes past one of them is not known.
const (
	rustValues = 24
	rustDepth  = 60
	rustText   = 400
)

// writesCargoConfig reports whether a call in the script writes a cargo config. The tokens, their brackets
// and the functions have been read before.
func (r *rustReader) writesCargoConfig() bool {
	w := &rustWriter{rustReader: r, names: map[string][]rustBinding{}, calls: map[string][]int{}, changes: map[string][]int{},
		returns: map[int][]int{}, open: map[int]int{}, alias: map[string]string{}, known: map[rustRange][]string{}, busy: map[rustRange]bool{}}
	w.collect()
	for i := 0; i < len(r.toks) && r.left > 0; i++ {
		r.left--
		if end := w.testModule(i); end > i {
			i = end
		} else if r.kind(i) == 'i' && w.writesAt(i) {
			return r.left > 0
		}
	}
	return false
}

// testModule returns the end of the module that is marked #[cfg(test)] or #[cfg(all(test, ...))] at token i, or -1. Cargo does not
// compile such a module into a build script, so a call in it is no evidence.
func (w *rustWriter) testModule(i int) int {
	if !w.is(i, "#") || !w.is(i+1, "[") || !w.is(i+2, "cfg") || !w.is(i+3, "(") {
		return -1
	}
	if !(w.is(i+4, "test") && w.is(i+5, ")")) && !(w.is(i+4, "all") && w.is(i+5, "(") && w.is(i+6, "test") && w.is(i+7, ",") &&
		w.toks[i+5].match+1 == w.toks[i+3].match) {
		return -1
	}
	if i = w.toks[i+1].match + 1; !w.is(i, "mod") || !w.ident(i+1) || !w.is(i+2, "{") {
		return -1
	}
	return w.toks[i+2].match
}

// blockEnd returns the end of the braces around token i.
func (w *rustWriter) blockEnd(i int) int {
	for i = w.toks[i].parent; i >= 0; i = w.toks[i].parent {
		if w.left--; w.is(i, "{") {
			return w.toks[i].match
		}
	}
	return len(w.toks)
}

// skipTo returns the first token from i on, in the same brackets, that is one of the texts, or that closes them.
func (w *rustWriter) skipTo(i int, texts ...string) int {
	for ; i < len(w.toks) && w.kind(i) != 'c'; i++ {
		if w.left--; w.kind(i) != 's' && slices.Contains(texts, w.toks[i].text) {
			return i
		}
		if w.kind(i) == 'o' {
			i = w.toks[i].match
		}
	}
	return i
}

// bind adds the only name of the pattern from i to j, when the pattern is a name or wraps one: p, mut p, Some(p).
func (w *rustWriter) bind(i, j int, b rustBinding) {
	name := -1
	for k := i; k < j; k++ {
		w.left--
		switch {
		case !w.ident(k) || w.is(k+1, "(") && k < j-1:
		case w.is(k-1, ":"): // a type
		default:
			if name >= 0 { // a pattern with parts
				b.init, b.closure, b.fn = -1, -1, 0
			}
			name = k
			b.tok = k
			w.names[w.toks[k].text] = append(w.names[w.toks[k].text], b)
		}
	}
	if name >= 0 && b.init < 0 && b.closure < 0 && b.fn == 0 {
		for k := i; k < j; k++ { // none of the names has the whole value
			if defs := w.names[w.toks[k].text]; w.ident(k) && len(defs) > 0 && defs[len(defs)-1].tok == k {
				defs[len(defs)-1] = b
				defs[len(defs)-1].tok = k
			}
		}
	}
}

func (w *rustWriter) collect() {
	for open, f := range w.bodies {
		w.open[f] = open
	}
	for _, fns := range w.fns {
		for _, f := range fns {
			open, ok := w.open[f.scope]
			for n, p := range f.params {
				if ok && len(fns) == 1 && p != "" && !strings.Contains(p, " ") {
					w.names[p] = append(w.names[p], rustBinding{tok: open, from: open, end: w.toks[open].match, init: -1, closure: -1, fn: f.scope, n: n})
				} else if ok {
					for _, q := range strings.Fields(p) {
						w.names[q] = append(w.names[q], rustBinding{tok: open, from: open, end: w.toks[open].match, init: -1, closure: -1})
					}
				}
			}
		}
	}
	for i := 0; i < len(w.toks) && w.left > 0; i++ {
		w.left--
		if w.kind(i) == 'o' && w.is(i, "|") {
			stop, n := w.toks[i].match, 0
			end := w.skipTo(stop+1, ",", ";", "=>")
			for k := i + 1; k < stop; n++ {
				next := w.skipTo(k, ",")
				w.bind(k, w.skipTo(k, ",", ":"), rustBinding{from: stop, end: end, init: -1, closure: i, n: n})
				k = next + 1
			}
			continue
		}
		if w.is(i, "=>") {
			arms := w.toks[i].parent
			if arms < 0 || !w.is(arms, "{") {
				continue
			}
			first := i - 1
			for first > arms && !w.is(first, ",") && !w.is(first, "=>") && !(w.is(first, "}") && first < i-1) {
				if w.left--; w.kind(first) == 'c' {
					first = w.toks[first].match
				}
				first--
			}
			m := arms - 1 // the value that is matched
			for m >= 0 && w.toks[m].parent == w.toks[arms].parent && !w.is(m, "match") && !w.is(m, ";") {
				if w.left--; w.kind(m) == 'c' {
					m = w.toks[m].match
				}
				m--
			}
			b := rustBinding{from: i, end: w.armEnd(i + 1), init: -1, closure: -1}
			if w.is(m, "match") {
				b.init, b.stop = m+1, arms
			}
			w.bind(first+1, w.skipTo(first+1, "if", "=>"), b)
			continue
		}
		if w.kind(i) != 'i' {
			continue
		}
		name := w.toks[i].text
		switch {
		case name == "let":
			j := w.skipTo(i+1, "=", ":", ";")
			eq := w.skipTo(j, "=", ";")
			if !w.is(eq, "=") {
				w.bind(i+1, j, rustBinding{from: eq, end: w.blockEnd(i), init: -1, closure: -1})
				continue
			}
			b := rustBinding{init: eq + 1, closure: -1}
			if w.is(i-1, "if") || w.is(i-1, "while") || w.is(i-1, "&&") {
				b.stop = w.skipTo(eq+1, "{", "&&")
				b.from = b.stop
				if o := w.skipTo(eq+1, "{"); w.is(o, "{") {
					b.end = w.toks[o].match
				}
			} else {
				b.stop = w.skipTo(eq+1, ";")
				if !w.is(eq+1, "if") {
					b.stop = min(b.stop, w.skipTo(eq+1, "else"))
				}
				b.from, b.end = b.stop, w.blockEnd(i)
			}
			w.bind(i+1, j, b)
		case name == "for" && !w.is(i+1, "<"):
			in := w.skipTo(i+1, "in", "{", ";")
			if o := w.skipTo(in, "{"); w.is(in, "in") && w.is(o, "{") {
				w.bind(i+1, in, rustBinding{from: o, end: w.toks[o].match, init: in + 1, stop: o, closure: -1})
			}
		case (name == "const" || name == "static") && !w.is(i-1, "'") && !w.is(i-1, "*"):
			k := i + 1
			if w.is(k, "mut") {
				k++
			}
			if eq := w.skipTo(k, "=", ";"); w.ident(k) && w.is(eq, "=") {
				end := w.blockEnd(i)
				w.names[w.toks[k].text] = append(w.names[w.toks[k].text], rustBinding{tok: k, from: -1, end: end, init: eq + 1, stop: w.skipTo(eq+1, ";"), closure: -1})
			}
		case name == "return":
			w.returns[w.toks[i].fn] = append(w.returns[w.toks[i].fn], i)
		case name == "use":
			std := w.is(i+1, "std") || w.is(i+1, "fs_err") || w.is(i+1, "::") && w.is(i+2, "std")
			for i++; i < len(w.toks) && !w.is(i, ";"); i++ {
				if w.left--; w.is(i, "as") && std {
					w.alias[w.text(i+1)] = w.text(i - 1)
				}
			}
		case w.ident(i):
			if w.is(i+1, "(") || w.is(i+1, "::") && w.is(i+2, "<") {
				w.calls[name] = append(w.calls[name], i)
			}
			if !w.is(i-1, ".") && !w.bound[i] && (w.is(i+1, ".") && w.is(i+3, "(") && rustChanges[w.text(i+2)] || w.is(i+1, "=") || w.is(i+1, "+=")) {
				w.changes[name] = append(w.changes[name], i)
			}
		}
	}
}

var rustChanges = wordSet(`push push_str push_back extend insert set_file_name set_extension pop clear`)

// armEnd returns the end of the arm of a match whose value starts at i.
func (w *rustWriter) armEnd(i int) int {
	if w.is(i, "{") {
		return w.toks[i].match + 1
	}
	return w.skipTo(i, ",")
}

// args returns the arguments in the brackets at open.
func (w *rustWriter) args(open int) []rustRange {
	var out []rustRange
	for i := open + 1; i < w.toks[open].match && len(out) < 200; {
		end := i
		for end < w.toks[open].match && !w.is(end, ",") {
			w.left--
			if w.kind(end) == 'o' {
				end = w.toks[end].match
			} else if w.is(end, "::") && w.is(end+1, "<") {
				end = max(end, w.afterTypes(end+1)-1)
			}
			end++
		}
		out = append(out, rustRange{i, end})
		i = end + 1
	}
	return out
}

// stdName returns the name of the function of the standard library that the tokens first to last name.
func (w *rustWriter) stdName(first, last int) string {
	name := w.text(last)
	if last == first {
		if to, ok := w.alias[name]; ok {
			name = to
		} else if w.other[name] || len(w.fns[name]) > 0 || w.vars[name] {
			return ""
		} else if !w.std[name] {
			return name
		}
		for _, m := range []string{"fs::", "env::", "iter::"} {
			if _, ok := rustWriteFns[m+name]; ok || rustSameFns[m+name] || m+name == "env::var" || m+name == "env::var_os" {
				return m + name
			}
		}
		return name
	}
	q := w.text(last - 2)
	if to, ok := w.alias[q]; ok {
		q = to
	} else if w.other[q] {
		return ""
	}
	if last-first > 2 && (!rustStdNames[w.text(first)] || w.other[w.text(first)] && w.alias[w.text(first)] == "") {
		return ""
	}
	return q + "::" + name
}

// flat returns the tokens from i to j as one text.
func (w *rustWriter) flat(i, j int) string {
	var b strings.Builder
	for ; i < j && b.Len() < rustText; i++ {
		w.left--
		if w.kind(i) == 's' {
			b.WriteByte('"')
		} else {
			b.WriteString(w.toks[i].text)
		}
	}
	return b.String()
}

func isCargoTarget(v []string) bool { return slices.ContainsFunc(v, cargoTargetRE.MatchString) }

// writesAt reports whether the name at token i is that of a call that writes a cargo config.
func (w *rustWriter) writesAt(i int) bool {
	open := i + 1
	if w.is(open, "::") && w.is(open+1, "<") {
		open = w.afterTypes(open + 1)
	}
	if !w.is(open, "(") || w.is(i-1, "fn") {
		return false
	}
	name := w.toks[i].text
	if !w.is(i-1, ".") {
		n, ok := rustWriteFns[w.stdName(w.pathStart(i), i)]
		if !ok {
			return false
		}
		args := w.args(open)
		return n < len(args) && isCargoTarget(w.value(args[n]))
	}
	switch name {
	case "open", "persist", "persist_noclobber", "arg", "args":
	default:
		return false
	}
	if len(w.fns[name]) > 0 {
		return false
	}
	args, from := w.args(open), w.chainStart(i)
	if len(args) != 1 || from < 0 {
		return false
	}
	switch name {
	case "open":
		return !w.other["OpenOptions"] && !w.other["File"] && w.opensToWrite(from, i-1) && isCargoTarget(w.value(args[0]))
	case "arg", "args":
		v := w.value(args[0])
		if slices.ContainsFunc(v, cargoShellRE.MatchString) {
			return true
		}
		return isCargoTarget(v) && w.copyTool(from, i, open)
	}
	return w.contains("tempfile") && isCargoTarget(w.value(args[0]))
}

func (w *rustWriter) contains(name string) bool {
	return slices.ContainsFunc(w.toks, func(t rustTok) bool { w.left--; return t.kind == 'i' && t.text == name })
}

// opensToWrite reports whether the tokens are options that open a file for writing, or a name for them.
func (w *rustWriter) opensToWrite(from, end int) bool {
	chain := w.flat(from, end)
	if rustWriteOpenRE.MatchString(chain) {
		return true
	}
	if d := w.binding(from); w.ident(from) && !w.is(from+1, "::") && d != nil && d.init >= 0 {
		init := w.flat(d.init, d.stop)
		return rustWriteOpenRE.MatchString(init) || rustOpenRE.MatchString(init) && rustWriteOpenRE.MatchString(init+w.flat(d.stop, end))
	}
	return false
}

// copyTool reports whether the last argument of the command that starts at from is the one in the bracket at
// open, and the command writes to its last argument.
func (w *rustWriter) copyTool(from, i, open int) bool {
	for k := from; k < i; k++ {
		if w.left--; w.is(k, "Command") && w.is(k+1, "::") && w.is(k+2, "new") && w.is(k+3, "(") {
			next := w.toks[open].match + 1
			if w.is(next, ".") && (w.is(next+1, "arg") || w.is(next+1, "args")) {
				return false
			}
			last := w.args(open)[0]
			if w.is(i, "args") {
				for last.from < last.to && w.is(last.from, "&") {
					last.from++
				}
				if !w.is(last.from, "[") {
					return false
				}
				list := w.args(last.from)
				if len(list) == 0 || !isCargoTarget(w.value(list[len(list)-1])) {
					return false
				}
			}
			return slices.ContainsFunc(w.value(rustRange{k + 4, w.toks[k+3].match}), func(s string) bool { return rustCopyTools[s] })
		}
	}
	return false
}

// binding returns what gives the name at token i its value there, or nil.
func (w *rustWriter) binding(i int) *rustBinding { return w.bindingOf(w.text(i), i) }

func (w *rustWriter) bindingOf(name string, i int) *rustBinding {
	var best *rustBinding
	defs := w.names[name]
	for k := range defs {
		if w.left--; w.left <= 0 {
			return nil
		}
		if d := &defs[k]; d.from < i && i < d.end && (best == nil || d.from >= best.from) {
			best = d
		}
	}
	return best
}

func textsOf(a, b []string) []string {
	for _, s := range b {
		if len(a) >= rustValues {
			break
		}
		if !slices.Contains(a, s) {
			a = append(a[:len(a):len(a)], s)
		}
	}
	return a
}

// combine joins every text of a with every text of b.
func combine(a, b []string, f func(a, b string) string) []string {
	var out []string
	for _, x := range a {
		for _, y := range b {
			s := f(x, y)
			if len(s) > rustText {
				s = "?"
			}
			out = textsOf(out, []string{s})
		}
	}
	return out
}

func joinPath(a, b string) string {
	if a == "" || strings.HasPrefix(b, "/") {
		return b
	}
	return strings.TrimRight(a, "/") + "/" + b
}

// upPath removes the last part of a path.
func upPath(s string) string {
	if i := strings.LastIndexAny(strings.TrimRight(s, "/"), `/\`); i > 0 {
		return s[:i]
	}
	return "?"
}

func mapText(v []string, f func(string) string) []string {
	return combine(v, []string{""}, func(a, _ string) string { return f(a) })
}

var notKnown = []string{"?"}

// value returns the texts that the expression in the range can have.
func (w *rustWriter) value(x rustRange) []string {
	if v, ok := w.known[x]; ok {
		return v
	}
	if w.left -= 4; w.left <= 0 || w.depth > rustDepth || w.busy[x] {
		return notKnown
	}
	w.busy[x] = true
	w.depth++
	v := w.read(x.from, x.to)
	w.depth--
	delete(w.busy, x)
	if len(v) == 0 {
		v = notKnown
	}
	w.known[x] = v
	return v
}

func (w *rustWriter) read(i, end int) []string {
	for w.is(i, "&") || w.is(i, "*") || w.is(i, "mut") || w.is(i, "return") || w.is(i, "unsafe") {
		i++
	}
	if i >= end {
		return nil
	}
	switch {
	case w.is(i, "if"):
		var v []string
		for i < end && w.is(i, "if") {
			o := w.skipTo(i+1, "{")
			if !w.is(o, "{") || o >= end {
				return nil
			}
			v = textsOf(v, w.block(o))
			if i = w.toks[o].match + 1; !w.is(i, "else") {
				return w.rest(i, end, v)
			}
			if i++; w.is(i, "{") {
				return w.rest(w.toks[i].match+1, end, textsOf(v, w.block(i)))
			}
		}
		return v
	case w.is(i, "match"):
		o := w.skipTo(i+1, "{")
		if !w.is(o, "{") || o >= end {
			return nil
		}
		var v []string
		for k := o + 1; k < w.toks[o].match; {
			arrow := w.skipTo(k, "=>")
			if !w.is(arrow, "=>") {
				break
			}
			stop := w.armEnd(arrow + 1)
			v = textsOf(v, w.value(rustRange{arrow + 1, stop}))
			if k = stop; w.is(k, ",") {
				k++
			}
		}
		return w.rest(w.toks[o].match+1, end, v)
	case w.is(i, "for"), w.is(i, "while"), w.is(i, "loop"):
		if o := w.skipTo(i+1, "{"); w.is(o, "{") && o < end {
			return w.rest(w.toks[o].match+1, end, nil)
		}
		return nil
	case w.is(i, "{"):
		return w.rest(w.toks[i].match+1, end, w.block(i))
	}
	// Sums, and what is no text.
	var v []string
	from := i
	for k := i; k < end; k++ {
		w.left--
		switch {
		case w.kind(k) == 'o':
			k = w.toks[k].match
		case w.is(k, "::") && w.is(k+1, "<"):
			k = max(k, w.afterTypes(k+1)-1)
		case w.is(k, "as"):
			end = k
		case w.is(k, "+"):
			v = w.add(v, rustRange{from, k})
			from = k + 1
		case w.kind(k) == 'p' && k > i && slices.Contains([]string{"==", "!=", "<", ">", "<=", ">=", "&&", "||", "..", "=", "-", "%"}, w.toks[k].text):
			return nil
		}
	}
	if from > i {
		return w.add(v, rustRange{from, end})
	}
	return w.chain(i, end)
}

func (w *rustWriter) add(v []string, x rustRange) []string {
	if v == nil {
		return w.value(x)
	}
	return combine(v, w.value(x), func(a, b string) string { return a + b })
}

// rest goes on after a block that ends before i: with calls on its value, or with what follows a statement.
func (w *rustWriter) rest(i, end int, v []string) []string {
	if i >= end {
		return v
	}
	if w.is(i, ".") || w.is(i, "?") {
		return w.after(i, i, end, v)
	}
	return w.value(rustRange{i, end})
}

// block returns the value of the last expression in the braces at open.
func (w *rustWriter) block(open int) []string {
	from := open + 1
	for i := from; i < w.toks[open].match; i++ {
		if w.left--; w.kind(i) == 'o' {
			i = w.toks[i].match
		} else if w.is(i, ";") {
			from = i + 1
		}
	}
	if from >= w.toks[open].match {
		return nil
	}
	return w.value(rustRange{from, w.toks[open].match})
}

// chain reads a value and the calls on it.
func (w *rustWriter) chain(i, end int) []string {
	switch {
	case w.kind(i) == 's':
		return w.after(i, i+1, end, []string{w.toks[i].text})
	case w.is(i, "("):
		args := w.args(i)
		if len(args) != 1 {
			return nil
		}
		return w.after(i, w.toks[i].match+1, end, w.value(args[0]))
	case w.is(i, "["):
		return w.after(i, w.toks[i].match+1, end, w.list(i))
	case w.kind(i) != 'i':
		return nil
	}
	last, open := i, i+1
	for w.is(open, "::") {
		if w.is(open+1, "<") {
			next := w.afterTypes(open + 1)
			if next == open+1 {
				return nil
			}
			open = next
			continue
		}
		last, open = open+1, open+2
	}
	name := w.text(last)
	switch {
	case w.is(open, "!") && w.kind(open+1) == 'o':
		return w.after(i, w.toks[open+1].match+1, end, w.macro(name, open+1))
	case w.is(open, "("):
		return w.after(i, w.toks[open].match+1, end, w.call(i, last, open))
	case w.is(open, "{"):
		return nil
	case last > i:
		return w.after(i, open, end, w.constant(name))
	}
	return w.after(i, open, end, w.variable(name, i))
}

func (w *rustWriter) list(open int) []string {
	var v []string
	for _, x := range w.args(open) {
		v = textsOf(v, w.value(x))
	}
	return v
}

func (w *rustWriter) constant(name string) []string {
	if defs := w.names[name]; len(defs) == 1 && defs[0].from < 0 {
		return w.value(rustRange{defs[0].init, defs[0].stop})
	}
	return nil
}

func cargoEnv(v []string) []string {
	if len(v) == 1 && v[0] == "CARGO_HOME" {
		return []string{"?/.cargo"}
	}
	return nil
}

func (w *rustWriter) macro(name string, open int) []string {
	if w.macros[name] {
		return nil
	}
	args := w.args(open)
	switch name {
	case "vec":
		return w.list(open)
	case "env", "option_env":
		if len(args) > 0 {
			return cargoEnv(w.value(args[0]))
		}
	case "concat":
		v := []string{""}
		for _, a := range args {
			v = combine(v, w.value(a), func(a, b string) string { return a + b })
		}
		return v
	case "format":
		if len(args) == 0 || w.kind(args[0].from) != 's' {
			return nil
		}
		text, named := w.toks[args[0].from].text, map[string]rustRange{}
		var plain []rustRange
		for _, a := range args[1:] {
			if w.kind(a.from) == 'i' && w.is(a.from+1, "=") {
				named[w.text(a.from)] = rustRange{a.from + 2, a.to}
			} else {
				plain = append(plain, a)
			}
		}
		v, at, n := []string{""}, 0, 0
		for _, m := range rustSlotRE.FindAllStringSubmatchIndex(text, 40) {
			w.left--
			part := notKnown
			key := ""
			if m[2] >= 0 {
				key = text[m[2]:m[3]]
			}
			x, ok := named[key]
			switch {
			case m[2] < 0:
				part = []string{text[m[0] : m[0]+1]}
			case ok:
				part = w.value(x)
			case key == "":
				if n < len(plain) {
					part = w.value(plain[n])
				}
				n++
			case key[0] >= '0' && key[0] <= '9':
				if k := int(key[0] - '0'); len(key) == 1 && k < len(plain) {
					part = w.value(plain[k])
				}
			default:
				if part = w.variable(key, open); len(part) == 0 {
					part = notKnown
				}
			}
			lead := text[at:m[0]]
			v = combine(v, part, func(a, b string) string { return a + lead + b })
			at = m[1]
		}
		return mapText(v, func(s string) string { return s + text[at:] })
	}
	return nil
}

// call returns the value of the function that the tokens first to last name.
func (w *rustWriter) call(first, last, open int) []string {
	name, args := w.text(last), w.args(open)
	if fns := w.fns[name]; len(fns) > 0 {
		if len(fns) != 1 || first != last && !w.is(last-2, "Self") && !w.is(last-2, "self") {
			return nil
		}
		return w.result(fns[0].scope)
	}
	full := w.stdName(first, last)
	switch {
	case rustSameFns[full] && len(args) == 1:
		return w.value(args[0])
	case (full == "env::var" || full == "env::var_os") && len(args) == 1:
		return cargoEnv(w.value(args[0]))
	case len(args) == 0 && (full == "PathBuf::new" || full == "String::new"):
		return []string{""}
	case full == "Vec::new" || full == "Vec::with_capacity":
		return []string{""}
	}
	if d := w.bindingOf(name, first); first == last && d != nil && d.init >= 0 && d.fn == 0 { // a closure
		i := d.init
		if w.is(i, "move") {
			i++
		}
		if w.kind(i) == 'o' && w.is(i, "|") {
			return w.value(rustRange{w.toks[i].match + 1, d.stop})
		}
		if w.is(i, "||") {
			return w.value(rustRange{i + 1, d.stop})
		}
	}
	return nil
}

// result returns what a function gives back.
func (w *rustWriter) result(f int) []string {
	open, ok := w.open[f]
	if !ok {
		return nil
	}
	v := w.block(open)
	for _, i := range w.returns[f] {
		v = textsOf(v, w.value(rustRange{i + 1, w.skipTo(i+1, ";", ",")}))
	}
	return v
}

// variable returns what the name holds at token i.
func (w *rustWriter) variable(name string, i int) []string {
	d := w.bindingOf(name, i)
	if d == nil {
		return nil
	}
	var v []string
	list := false
	switch {
	case d.fn != 0:
		v = w.given(w.rustReader.names[d.fn], d.n)
	case d.closure >= 0:
		v = w.passed(d.closure, d.n)
	case d.init >= 0:
		v = w.value(rustRange{d.init, d.stop})
		init := w.flat(d.init, min(d.stop, d.init+3))
		list = strings.HasPrefix(init, "Vec") || strings.HasPrefix(init, "vec") || strings.HasPrefix(init, "[")
	}
	if d.from < 0 {
		return v
	}
	if len(v) == 0 {
		v = notKnown
	}
	for _, c := range w.changes[name] {
		if w.left -= 2; w.left <= 0 {
			return nil
		}
		if c <= d.from || c >= i || w.bindingOf(name, c) != d {
			continue
		}
		next := w.changed(v, c, list)
		if around := w.toks[c].parent; around >= 0 && w.toks[around].match < i && !(w.is(around-1, "unsafe")) {
			next = textsOf(next, v) // only on some ways to here
		}
		v = next
	}
	return v
}

// changed returns the value after the change at token c.
func (w *rustWriter) changed(v []string, c int, list bool) []string {
	if w.is(c+1, "=") || w.is(c+1, "+=") {
		x := w.value(rustRange{c + 2, w.skipTo(c+2, ";", ",")})
		if w.is(c+1, "=") {
			return x
		}
		return combine(v, x, func(a, b string) string { return a + b })
	}
	args := w.args(c + 3)
	var arg []string
	if len(args) > 0 {
		arg = w.value(args[len(args)-1])
	}
	switch name := w.text(c + 2); {
	case list && (name == "push" || name == "push_back" || name == "insert" || name == "extend"):
		if len(v) == 1 && v[0] == "" {
			return arg
		}
		return textsOf(v, arg)
	case list:
		return v
	case name == "push":
		return combine(v, arg, joinPath)
	case name == "push_str":
		return combine(v, arg, func(a, b string) string { return a + b })
	case name == "set_file_name":
		return combine(v, arg, func(a, b string) string { return joinPath(upPath(a), b) })
	case name == "pop":
		return mapText(v, upPath)
	case name == "clear":
		return []string{""}
	}
	return notKnown
}

// given returns what the calls of a function hand to its parameter n.
func (w *rustWriter) given(name string, n int) []string {
	var v []string
	self := false
	if fns := w.fns[name]; len(fns) == 1 {
		self = len(fns[0].params) > 0 && strings.TrimSpace(fns[0].params[0]) == "self"
	}
	for _, i := range w.calls[name] {
		if w.left--; w.left <= 0 || w.is(i-1, "fn") {
			continue
		}
		open := i + 1
		if w.is(open, "::") {
			open = w.afterTypes(open + 1)
		}
		k := n
		if self && w.is(i-1, ".") {
			k--
		}
		if !w.is(open, "(") || k < 0 {
			continue
		}
		if args := w.args(open); k < len(args) {
			v = textsOf(v, w.value(args[k]))
		}
	}
	return v
}

// passed returns what parameter n of the closure at bar is given.
func (w *rustWriter) passed(bar, n int) []string {
	i := bar - 1
	if w.is(i, "move") {
		i--
	}
	if w.is(i, "=") && w.ident(i-1) && (w.is(i-2, "let") || w.is(i-2, "mut")) {
		return w.given(w.text(i-1), n)
	}
	p := w.toks[bar].parent
	if n != 0 || p < 1 || !w.is(p, "(") || !w.is(p-2, ".") || !rustCallMethods[w.text(p-1)] {
		return nil
	}
	from := w.chainStart(p - 1)
	if from < 0 {
		return nil
	}
	return w.value(rustRange{from, p - 2})
}

// after reads the calls from i on that are made on v. The value began at token from.
func (w *rustWriter) after(from, i, end int, v []string) []string {
	if len(v) == 0 {
		v = notKnown
	}
	for i < end && w.left > 0 {
		if w.left--; w.is(i, "?") {
			i++
			continue
		}
		if len(v) > 1 && w.is(i, "[") {
			return nil // one of several
		}
		if w.is(i, "[") {
			i = w.toks[i].match + 1
			continue
		}
		if !w.is(i, ".") || w.kind(i+1) != 'i' {
			return nil
		}
		name, open := w.text(i+1), i+2
		if name == "await" {
			i += 2
			continue
		}
		if w.is(open, "::") {
			open = w.afterTypes(open + 1)
		}
		if !w.is(open, "(") {
			return nil // a field
		}
		i = w.toks[open].match + 1
		args := w.args(open)
		arg := func() []string {
			if len(args) != 1 {
				return notKnown
			}
			return w.value(args[0])
		}
		body := func() []string { // what the closure in the brackets returns
			if len(args) == 0 {
				return nil
			}
			k := args[0].from
			if w.is(k, "move") {
				k++
			}
			switch {
			case w.is(k, "||"):
				return w.value(rustRange{k + 1, args[0].to})
			case w.kind(k) == 'o' && w.is(k, "|"):
				return w.value(rustRange{w.toks[k].match + 1, args[0].to})
			case args[0].to-k == 1 && len(w.fns[w.text(k)]) == 1:
				return w.result(w.fns[w.text(k)][0].scope)
			case rustSameFns[w.flat(k, args[0].to)]:
				return v
			}
			return nil
		}
		switch {
		case len(w.fns[name]) == 1 && !rustSameMethods[name] && name != "join":
			v = w.result(w.fns[name][0].scope)
		case len(w.fns[name]) > 0:
			return nil
		case rustSameMethods[name]:
		case name == "join":
			v = combine(v, arg(), joinPath)
		case name == "map" || name == "and_then" || name == "flat_map":
			v = body()
		case name == "or_else" || name == "unwrap_or_else":
			v = textsOf(v, body())
		case name == "or" || name == "unwrap_or" || name == "chain":
			v = textsOf(v, arg())
		case name == "parent":
			v = mapText(v, upPath)
		case name == "with_file_name":
			v = combine(v, arg(), func(a, b string) string { return joinPath(upPath(a), b) })
		case rustPickMethods[name]:
			if len(v) > 1 {
				return nil
			}
		default:
			return nil
		}
		if len(v) == 0 {
			v = notKnown
		}
	}
	return v
}
