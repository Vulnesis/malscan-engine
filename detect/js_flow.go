package detect

import (
	"regexp"
	"strings"
)

// A bounded reader of JavaScript that follows a downloaded value from the call that fetches it to the call
// that runs it, through callbacks, functions, await and Promise, over any number of lines.

// jsFlow says how a value depends on a download.
type jsFlow uint8

const (
	flowWhole      jsFlow = 1 << iota // the downloaded text, decoded or not, or a part that the server names
	flowEntry                         // one entry of a downloaded list
	flowMixed                         // text of the package with a downloaded value in it
	flowEntryMixed                    // text of the package with an entry of a downloaded list in it
	flowEnv                           // the whole environment of the process, in any form
	flowAwait                         // what an awaited call gave, wherever that call is from
)

func (f jsFlow) mixed() jsFlow {
	out := f & (flowMixed | flowEntryMixed | flowEnv | flowAwait)
	if f&flowWhole != 0 {
		out |= flowMixed
	}
	if f&flowEntry != 0 {
		out |= flowEntryMixed
	}
	return out
}

// asCode is f for eval and new Function: a downloaded value inside a text that is run as code is code.
func (f jsFlow) asCode() jsFlow {
	if f&flowMixed != 0 {
		f |= flowWhole
	}
	if f&flowEntryMixed != 0 {
		f |= flowEntry
	}
	return f
}

func (f jsFlow) entry() jsFlow {
	if f&(flowWhole|flowEntry) != 0 {
		return flowEntry | f&(flowMixed|flowEntryMixed|flowEnv|flowAwait)
	}
	return f
}

const (
	jsMaxTokens = 600_000
	jsMaxSteps  = 12_000_000     // for one text
	jsMaxWork   = 3 * jsMaxSteps // for all the texts of one call
	jsMaxPasses = 12
	jsMaxDepth  = 200
	jsMaxChain  = 4_000 // tokens of one a.b(c).d
)

type jsTok struct {
	kind byte // 'i' name or keyword, 's' text, 'n' number, 'r' regular expression, 'p' sign
	text string
	pos  int
	nl   bool // a line break stands before it
	pair int  // the other bracket, or -1
}

// jsTokens splits s into tokens. A template literal becomes a sum in brackets: `a ${b}` is ("a "+(b)).
func jsTokens(s string) []jsTok {
	var toks []jsTok
	nl := false
	add := func(kind byte, text string, pos int) {
		toks = append(toks, jsTok{kind: kind, text: text, pos: pos, nl: nl, pair: -1})
		nl = false
	}
	var braces []bool             // the open { and whether it is the ${ of a template
	template := func(i int) int { // i is after the ` or the } that ends an expression
		from := i
		for i < len(s) {
			switch {
			case s[i] == '\\':
				i += 2
				continue
			case s[i] == '`':
				add('s', s[from:i], from)
				add('p', ")", i)
				return i + 1
			case s[i] == '$' && i+1 < len(s) && s[i+1] == '{':
				add('s', s[from:i], from)
				add('p', "+", i)
				add('p', "(", i)
				braces = append(braces, true)
				return i + 2
			}
			i++
		}
		return len(s)
	}
	for i := 0; i < len(s) && len(toks) < jsMaxTokens; {
		c := s[i]
		switch {
		case c == '\n':
			nl = true
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case strings.HasPrefix(s[i:], "//") || i == 0 && strings.HasPrefix(s, "#!"):
			if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
				i += n
			} else {
				i = len(s)
			}
		case strings.HasPrefix(s[i:], "/*"):
			n := strings.Index(s[i+2:], "*/")
			if n < 0 {
				return toks
			}
			nl = nl || strings.Contains(s[i:i+2+n], "\n")
			i += n + 4
		case c == '"' || c == '\'':
			j := i + 1
			for j < len(s) && s[j] != c && s[j] != '\n' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j, len(s))
			add('s', s[i+1:j], i)
			i = j + 1
		case c == '`':
			add('p', "(", i)
			i = template(i + 1)
		case isWordChar(c) || c == '$' || c == '#' || c >= 0x80:
			j := i + 1
			for j < len(s) && (isWordChar(s[j]) || s[j] == '$' || s[j] >= 0x80) {
				j++
			}
			kind := byte('i')
			if c >= '0' && c <= '9' {
				kind = 'n'
			}
			add(kind, s[i:j], i)
			i = j
		case c == '/' && jsRegexAllowed(toks):
			j, class := i+1, false
			for j < len(s) && s[j] != '\n' && (s[j] != '/' || class) {
				switch s[j] {
				case '\\':
					j++
				case '[':
					class = true
				case ']':
					class = false
				}
				j++
			}
			for j++; j < len(s) && isWordChar(s[j]); j++ {
			}
			j = min(j, len(s))
			add('r', s[i:j], i)
			i = j
		case c == '}' && len(braces) > 0 && braces[len(braces)-1]:
			braces = braces[:len(braces)-1]
			add('p', ")", i)
			add('p', "+", i)
			i = template(i + 1)
		default:
			if c == '{' {
				braces = append(braces, false)
			} else if c == '}' && len(braces) > 0 {
				braces = braces[:len(braces)-1]
			}
			n := 1
			for _, op := range []string{"===", "!==", "...", "**=", "??=", "||=", "&&=", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "+=", "-=", "*=", "++", "--"} {
				if strings.HasPrefix(s[i:], op) {
					n = len(op)
					break
				}
			}
			add('p', s[i:i+n], i)
			i += n
		}
	}
	var open []int
	for i := range toks {
		if toks[i].kind != 'p' {
			continue
		}
		switch toks[i].text {
		case "(", "[", "{":
			open = append(open, i)
		case ")", "]", "}":
			want := map[string]string{")": "(", "]": "[", "}": "{"}[toks[i].text]
			if n := len(open); n > 0 && toks[open[n-1]].text == want {
				toks[i].pair, toks[open[n-1]].pair = open[n-1], i
				open = open[:n-1]
			}
		}
	}
	return toks
}

// jsWordsBeforeValue are keywords after which a value begins.
var jsWordsBeforeValue = map[string]bool{
	"return": true, "typeof": true, "case": true, "in": true, "of": true, "delete": true, "void": true, "throw": true,
	"new": true, "do": true, "else": true, "await": true, "yield": true, "instanceof": true,
}

func jsRegexAllowed(toks []jsTok) bool {
	if len(toks) == 0 {
		return true
	}
	switch t := toks[len(toks)-1]; t.kind {
	case 'i':
		return jsWordsBeforeValue[t.text]
	case 'p':
		return t.text != ")" && t.text != "]" && t.text != "}" && t.text != "++" && t.text != "--"
	}
	return false
}

type jsFunc struct {
	params     [][]string
	object     []bool // the parameter is written as {a, b}
	start, end int    // tokens of the body, without the brackets of a block
	block      bool
	parent     *jsFunc
	names      map[string]bool // declared here
	ret        jsFlow
	arrowAt    int
}

type jsVar struct {
	scope *jsFunc
	name  string
}

type jsReader struct {
	t       []jsTok
	funcs   []*jsFunc
	at      map[int]*jsFunc // by the token on which the function begins
	scope   []*jsFunc       // per token
	vars    map[jsVar]jsFlow
	calls   map[jsVar]map[*jsFunc]bool // the functions that a name can stand for
	mods    map[jsVar]string           // name -> module
	runners map[jsVar]bool             // names of exec and execSync
	fetches map[jsVar]bool             // names of get and request of a network module
	hidden  map[jsVar]bool             // names of a function of child_process that the text does not say
	steps   int
	max     int // of steps
	changed bool
}

var jsNotNames = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "function": true, "return": true, "with": true, "await": true,
	"typeof": true, "new": true, "in": true, "of": true, "else": true, "do": true, "case": true, "void": true, "delete": true, "yield": true,
}

func newJSReader(src string, budget int) *jsReader {
	r := &jsReader{max: budget, t: jsTokens(src), at: map[int]*jsFunc{}, vars: map[jsVar]jsFlow{}, calls: map[jsVar]map[*jsFunc]bool{},
		mods: map[jsVar]string{}, runners: map[jsVar]bool{}, fetches: map[jsVar]bool{}, hidden: map[jsVar]bool{}}
	if len(r.t) >= jsMaxTokens {
		return nil
	}
	r.readFunctions()
	r.readScopes()
	return r
}

func (r *jsReader) is(i int, text string) bool {
	return i >= 0 && i < len(r.t) && r.t[i].kind == 'p' && r.t[i].text == text
}

func (r *jsReader) word(i int, text string) bool {
	return i >= 0 && i < len(r.t) && r.t[i].kind == 'i' && r.t[i].text == text
}

func (r *jsReader) name(i int) bool {
	return i >= 0 && i < len(r.t) && r.t[i].kind == 'i'
}

// readFunctions finds function f(a) {}, (a) => x, a => x and the methods f(a) {}.
func (r *jsReader) readFunctions() {
	add := func(at, pFrom, pTo, body int, arrow int) {
		if body >= len(r.t) || r.at[at] != nil {
			return
		}
		f := &jsFunc{names: map[string]bool{}, arrowAt: arrow}
		for _, a := range r.split(pFrom, pTo) {
			f.params = append(f.params, r.patternNames(a[0], a[1]))
			f.object = append(f.object, r.is(a[0], "{"))
		}
		if r.is(body, "{") && r.t[body].pair > 0 {
			f.start, f.end, f.block = body+1, r.t[body].pair, true
		} else if arrow > 0 {
			f.start, f.end = body, r.exprEnd(body)
		} else {
			return
		}
		r.funcs = append(r.funcs, f)
		r.at[at] = f
	}
	for i := range r.t {
		switch {
		case r.word(i, "function"):
			p := i + 1
			if r.is(p, "*") {
				p++
			}
			if r.name(p) {
				p++
			}
			if r.is(p, "(") && r.t[p].pair > 0 {
				add(i, p+1, r.t[p].pair, r.t[p].pair+1, 0)
			}
		case r.is(i, "=>"):
			from, to := i-1, i
			if r.is(i-1, ")") && r.t[i-1].pair >= 0 {
				from, to = r.t[i-1].pair, i-1
			} else if !r.name(i - 1) {
				continue
			}
			at := from
			if r.word(at-1, "async") {
				at--
			}
			if r.is(from, "(") {
				from++
			}
			add(at, from, to, i+1, i)
		case r.is(i, "(") && r.t[i].pair > 0 && r.is(r.t[i].pair+1, "{") && r.name(i-1) && !jsNotNames[r.t[i-1].text] && !r.word(i-2, "function") && !r.is(i-2, "*"):
			add(i-1, i+1, r.t[i].pair, r.t[i].pair+1, 0) // a method
		}
	}
}

// patternNames are the names that a parameter or the left side of an assignment declares.
func (r *jsReader) patternNames(from, to int) []string {
	var out []string
	for i := from; i < to; i++ {
		if r.is(i, "=") {
			i = r.exprEnd(i+1) - 1 // a default value
			continue
		}
		if r.name(i) && !r.is(i+1, ":") {
			out = append(out, r.t[i].text)
		}
	}
	return out
}

func (r *jsReader) readScopes() {
	r.scope = make([]*jsFunc, len(r.t))
	starts := map[int][]*jsFunc{}
	for _, f := range r.funcs {
		starts[f.start] = append(starts[f.start], f)
	}
	var cur *jsFunc
	for i := range r.t {
		for cur != nil && i >= cur.end {
			cur = cur.parent
		}
		for _, f := range starts[i] {
			if f.end > i {
				f.parent = cur
				cur = f
			}
		}
		r.scope[i] = cur
	}
	for _, f := range r.funcs {
		for _, p := range f.params {
			for _, n := range p {
				f.names[n] = true
			}
		}
	}
	for i := range r.t {
		if !r.name(i) {
			continue
		}
		switch r.t[i].text {
		case "var", "let", "const":
			for i+1 < len(r.t) {
				end := i + 2
				if (r.is(i+1, "{") || r.is(i+1, "[")) && r.t[i+1].pair > 0 {
					end = r.t[i+1].pair + 1
				}
				r.declare(i, r.patternNames(i+1, end))
				if r.is(end, "=") {
					end = r.exprEnd(end + 1)
				}
				if !r.is(end, ",") {
					break
				}
				i = end
			}
		case "function":
			if r.name(i + 1) {
				r.declare(i, []string{r.t[i+1].text})
			}
		}
	}
	for i := range r.t {
		f := r.at[i]
		if f == nil {
			continue
		}
		switch {
		case r.word(i, "function") && r.name(i+1):
			r.bind(r.key(i, r.t[i+1].text), f)
		case r.is(i-1, "=") && r.name(i-2), r.is(i-1, ":") && r.name(i-2):
			r.bind(r.key(i-2, r.t[i-2].text), f)
		case r.word(i-1, "async") && r.is(i-2, "=") && r.name(i-3):
			r.bind(r.key(i-3, r.t[i-3].text), f)
		case f.arrowAt == 0 && r.is(i+1, "("):
			r.bind(jsVar{nil, r.t[i].text}, f)
		}
	}
}

func (r *jsReader) declare(i int, names []string) {
	if f := r.scope[i]; f != nil {
		for _, n := range names {
			f.names[n] = true
		}
	}
}

// key is the variable that a name stands for at token i.
func (r *jsReader) key(i int, name string) jsVar {
	for f := r.scope[i]; f != nil && r.steps <= r.max; f = f.parent {
		r.steps++
		if f.names[name] {
			return jsVar{f, name}
		}
	}
	return jsVar{nil, name}
}

func (r *jsReader) bind(v jsVar, f *jsFunc) {
	if r.calls[v] == nil {
		r.calls[v] = map[*jsFunc]bool{}
	}
	if !r.calls[v][f] {
		r.calls[v][f] = true
		r.changed = true
	}
}

func (r *jsReader) taint(v jsVar, f jsFlow) {
	if old := r.vars[v]; old|f != old {
		r.vars[v] = old | f
		r.changed = true
	}
}

// skip returns the token after i, or after its closing bracket.
func (r *jsReader) skip(i int) int {
	if r.t[i].pair > i {
		return r.t[i].pair + 1
	}
	return i + 1
}

// exprEnd is the first token after the expression that begins at i.
func (r *jsReader) exprEnd(i int) int {
	from := i
	for i < len(r.t) && r.steps <= r.max {
		r.steps++
		t := r.t[i]
		if t.kind == 'p' {
			switch t.text {
			case ";", ",", ")", "]", "}":
				return i
			}
		}
		// Without a semicolon a line ends the expression unless one of the two lines asks for the other.
		if i > from && t.nl && t.kind != 'p' {
			if p := r.t[i-1]; p.kind != 'p' && !(p.kind == 'i' && jsWordsBeforeValue[p.text]) || p.kind == 'p' && (p.text == ")" || p.text == "]" || p.text == "}") {
				if t.kind != 'i' || t.text != "in" && t.text != "instanceof" {
					return i
				}
			}
		}
		i = r.skip(i)
	}
	return i
}

// split cuts a list at its commas.
func (r *jsReader) split(from, to int) [][2]int {
	return r.cut(from, to, ",")
}

func (r *jsReader) cut(from, to int, signs ...string) [][2]int {
	var out [][2]int
	start := from
	for i := from; i < to && r.steps <= r.max; i = r.skip(i) {
		r.steps++
		if r.t[i].kind != 'p' {
			continue
		}
		for _, s := range signs {
			if r.t[i].text == s {
				out = append(out, [2]int{start, i})
				start = i + 1
				break
			}
		}
	}
	if start < to {
		out = append(out, [2]int{start, to})
	}
	return out
}

var (
	// jsSources are functions that fetch what their first argument names.
	jsSources = map[string]bool{"fetch": true, "axios": true, "got": true, "needle": true, "request": true, "superagent": true, "phin": true, "bent": true, "centra": true}
	// jsNetModules are the modules whose get and request do so.
	jsNetModules = map[string]bool{"http": true, "https": true, "axios": true, "got": true, "needle": true, "request": true, "superagent": true, "undici": true,
		"node-fetch": true, "phin": true, "bent": true, "centra": true, "http2": true, "cross-fetch": true, "follow-redirects": true, "request-promise": true}
	jsNetMethods = map[string]bool{"get": true, "request": true, "post": true, "fetch": true}
	// jsKeeps are functions that give their argument back in another form.
	jsKeeps = map[string]bool{"String": true, "atob": true, "unescape": true, "decodeURIComponent": true, "decodeURI": true, "structuredClone": true,
		"encodeURIComponent": true, "encodeURI": true, "btoa": true, "URLSearchParams": true, "Blob": true, "Set": true, "Array": true}
	// jsKeepsMethod are methods whose result is made from the value they are called on.
	jsKeepsMethod = map[string]bool{"toString": true, "trim": true, "trimEnd": true, "trimStart": true, "text": true, "json": true, "split": true,
		"replace": true, "replaceAll": true, "slice": true, "substring": true, "substr": true, "concat": true, "join": true, "reverse": true, "filter": true,
		"flat": true, "pop": true, "shift": true, "at": true, "find": true, "catch": true, "finally": true, "buffer": true, "arrayBuffer": true, "blob": true,
		"sort": true, "match": true, "body": true, "toLowerCase": true, "normalize": true, "valueOf": true, "on": true, "once": true, "setEncoding": true, "end": true}
	// jsEach are the methods that call a function with each entry of a list.
	jsEach = map[string]bool{"forEach": true, "map": true, "filter": true, "some": true, "every": true, "flatMap": true, "find": true}
	// jsNoText are properties of an answer that are no text of its body.
	jsNoText  = map[string]bool{"length": true, "status": true, "statusCode": true, "ok": true, "headers": true, "statusText": true, "statusMessage": true}
	jsStatics = map[string]bool{"Buffer.from": true, "JSON.parse": true, "Promise.all": true, "Promise.resolve": true, "Promise.race": true,
		"Object.values": true, "Object.keys": true, "Object.entries": true, "Array.from": true, "Buffer.concat": true, "Object.assign": true, "String.raw": true, "JSON.stringify": true, "querystring.stringify": true, "qs.stringify": true}
	jsShells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "cmd": true, "powershell": true, "pwsh": true}
)

// value says how the expression in the tokens from..to depends on a download.
func (r *jsReader) value(from, to, depth int) jsFlow {
	r.steps++
	if depth > jsMaxDepth || r.steps > r.max {
		return 0
	}
	if r.word(from, "await") && from+1 < to {
		f := r.value(from+1, to, depth+1)
		if r.is(to-1, ")") && r.name(from+1) && len(r.cut(from, to, "+", "?", "||", "&&", "??")) == 1 {
			f |= flowAwait
		}
		return f
	}
	for from < to && (r.word(from, "yield") || r.is(from, "...")) {
		from++
	}
	if from >= to || r.at[from] != nil && !r.is(r.funcEnd(from), "(") {
		return 0
	}
	if parts := r.cut(from, to, ","); len(parts) > 1 {
		var f jsFlow
		for _, p := range parts {
			f |= r.value(p[0], p[1], depth+1)
		}
		return f
	}
	if parts := r.cut(from, to, "?"); len(parts) > 1 {
		var f jsFlow
		for _, p := range r.cut(parts[1][0], to, ":", "?") {
			f |= r.value(p[0], p[1], depth+1)
		}
		return f
	}
	if parts := r.cut(from, to, "||", "&&", "??"); len(parts) > 1 {
		var f jsFlow
		for _, p := range parts {
			f |= r.value(p[0], p[1], depth+1)
		}
		return f
	}
	if len(r.cut(from, to, "===", "!==", "==", "!=", "<", ">", "<=", ">=")) > 1 || r.is(from, "!") {
		return 0
	}
	if parts := r.cut(from, to, "+"); len(parts) > 1 {
		var f jsFlow
		text := false
		if first := r.t[parts[0][0]]; first.kind == 's' && parts[0][1] == parts[0][0]+1 && shellWrapRE.MatchString(first.text) {
			// 'sh -c "' + x + '"' runs x
			if g := r.value(parts[1][0], parts[1][1], depth+1); g&(flowWhole|flowEntry) != 0 {
				return g
			}
		}
		for _, p := range parts {
			if r.t[p[0]].kind == 's' {
				text = text || strings.TrimSpace(r.t[p[0]].text) != ""
				if p[1] == p[0]+1 {
					continue
				}
			}
			f |= r.value(p[0], p[1], depth+1)
		}
		if text {
			f = f.mixed()
		}
		return f
	}
	return r.chain(from, to, depth+1)
}

// shellWrapRE is the beginning of a command that gives the rest of it to a shell.
var shellWrapRE = regexp.MustCompile(`(?i)^\s*(?:\S*/)?(?:sh|bash|zsh|dash|cmd|powershell|pwsh)(?:\.exe)?\s(?:.*\s)?(?:-[a-z]*c|/[ck]|-command)\s*\\?["']?$`)

func (r *jsReader) funcEnd(at int) int {
	f := r.at[at]
	if f.block {
		return f.end + 1
	}
	return f.end
}

// module is the module that the tokens at i load: require('x'), or a name that stands for it.
func (r *jsReader) module(i int) (string, int) {
	if (r.word(i, "require") || r.word(i, "import")) && r.is(i+1, "(") && i+2 < len(r.t) && r.t[i+2].kind == 's' && r.is(i+3, ")") {
		return strings.TrimPrefix(r.t[i+2].text, "node:"), i + 4
	}
	if (r.word(i, "global") || r.word(i, "globalThis")) && r.is(i+1, ".") && r.name(i+2) {
		return r.mods[jsVar{nil, "global." + r.t[i+2].text}], i + 3
	}
	if r.name(i) {
		return r.mods[r.key(i, r.t[i].text)], i + 1
	}
	return "", i + 1
}

// chain is a value followed by its properties and calls: a.b(c)[d].
func (r *jsReader) chain(i, to, depth int) jsFlow {
	var f jsFlow
	if i >= to {
		return 0
	}
	if r.word(i, "new") {
		if r.word(i+1, "Promise") && r.is(i+2, "(") && r.t[i+2].pair > 0 {
			f, i = r.promise(i+3, depth), r.t[i+2].pair+1
		} else {
			i++
		}
	}
	if i >= to {
		return f
	}
	mod, next := r.module(i)
	switch t := r.t[i]; {
	case f != 0:
		next = i
	case mod != "":
		if jsNetModules[mod] && r.is(next, "(") {
			f, next = r.fetched(next), r.skip(next)
		}
	case r.is(i, "("), r.is(i, "["):
		if t.pair < 0 {
			return 0
		}
		f, next = r.value(i+1, t.pair, depth), t.pair+1
	case r.is(i, "{"):
		if t.pair < 0 {
			return 0
		}
		for _, p := range r.split(i+1, t.pair) { // {a: x, y}
			if r.is(p[0]+1, ":") {
				p[0] += 2
			}
			f |= r.value(p[0], p[1], depth)
		}
		next = t.pair + 1
	case t.kind == 'i' && t.text == "process" && r.is(i+1, ".") && r.word(i+2, "env"):
		f, next = flowEnv, i+3
	case t.kind == 'i' && r.is(i+1, "(") && r.t[i+1].pair > 0 && r.isRunner(i+1):
		f, next = r.printsEnv(i+1), r.t[i+1].pair+1
	case t.kind == 'i' && r.is(i+1, "(") && r.t[i+1].pair > 0:
		v, end := r.key(i, t.text), r.t[i+1].pair
		switch fns := r.calls[v]; {
		case len(fns) > 0:
			for fn := range fns {
				f |= fn.ret
			}
		case jsSources[t.text] || r.fetches[v]:
			f = r.fetched(i + 1)
		case jsKeeps[t.text]:
			f = r.value(i+2, end, depth)
		}
		next = end + 1
	case t.kind == 'i' && r.is(i+1, ".") && r.name(i+2) && r.is(i+3, "(") && r.t[i+3].pair > 0 && jsStatics[t.text+"."+r.t[i+2].text]:
		f, next = r.value(i+4, r.t[i+3].pair, depth), r.t[i+3].pair+1
		if t.text == "Buffer" || t.text == "JSON" {
			if args := r.split(i+4, r.t[i+3].pair); len(args) > 0 {
				f = r.value(args[0][0], args[0][1], depth)
			}
		}
	case t.kind == 'i':
		f = r.vars[r.key(i, t.text)]
	}
	for i = next; i < to && r.steps <= r.max; {
		r.steps++
		switch {
		case (r.is(i, ".") || r.is(i, "?.")) && r.name(i+1):
			name := r.t[i+1].text
			i += 2
			if r.is(i, "?.") {
				i++
			}
			if !r.is(i, "(") || r.t[i].pair < 0 {
				if jsNoText[name] {
					f = 0
				}
				if name != "env" {
					f &^= flowEnv // one variable by its name
				}
				continue
			}
			from, end := i+1, r.t[i].pair
			switch {
			case jsNetModules[mod] && jsNetMethods[name]:
				f = r.fetched(i)
			case name == "decode": // new TextDecoder().decode(x)
				f |= r.value(from, end, depth)
			case r.isRunner(i):
				f = r.printsEnv(i)
			case (name == "then" || name == "map" || name == "flatMap") && f != 0:
				if g, known := r.result(from, end); known {
					f = g
				}
			case !jsKeepsMethod[name]:
				var g jsFlow
				for fn := range r.calls[jsVar{nil, name}] { // a method of the package
					g |= fn.ret
				}
				f = g
			}
			mod = ""
			i = end + 1
		case r.is(i, "?."):
			i++
		case r.is(i, "[") && r.t[i].pair > 0:
			if r.name(i + 1) {
				f = f.entry()
			}
			f &^= flowEnv
			i = r.t[i].pair + 1
		case r.is(i, "(") && r.t[i].pair > 0:
			i = r.t[i].pair + 1
		default:
			return f
		}
	}
	return f
}

// fetched is flowWhole when the call with the bracket at i asks another computer. An address of this
// computer is a service of the package itself.
func (r *jsReader) fetched(i int) jsFlow {
	local := false
	for j := i + 1; j < r.t[i].pair; j = r.skip(j) {
		if r.is(j, ",") {
			break
		}
		if k := j; r.t[k].kind == 's' || r.is(k, "(") && k+1 < len(r.t) && r.t[k+1].kind == 's' {
			if r.t[k].kind != 's' {
				k++
			}
			if localAddressRE.MatchString(r.t[k].text) {
				local = true
			} else if remoteAddressRE.MatchString(r.t[k].text) {
				return flowWhole // one of two addresses
			}
		}
	}
	if local {
		return 0
	}
	return flowWhole
}

var remoteAddressRE = regexp.MustCompile(`(?i)^\s*https?://[^/]`)

var localAddressRE = regexp.MustCompile(`(?i)^\s*https?://(?:127\.\d+\.\d+\.\d+|localhost|\[::1\])(?:[:/]|$)`)

// result is what the function in the first argument returns.
func (r *jsReader) result(from, to int) (jsFlow, bool) {
	var f jsFlow
	known := false
	for _, a := range r.split(from, to)[:min(1, len(r.split(from, to)))] {
		for fn := range r.functions(a[0], a[1]) {
			f, known = f|fn.ret, true
		}
	}
	return f, known
}

// functions are those that an argument can stand for.
func (r *jsReader) functions(from, to int) map[*jsFunc]bool {
	if from >= to {
		return nil
	}
	if fn := r.at[from]; fn != nil {
		return map[*jsFunc]bool{fn: true}
	}
	if r.word(from, "async") && r.at[from+1] != nil {
		return map[*jsFunc]bool{r.at[from+1]: true}
	}
	if to == from+1 && r.name(from) {
		return r.calls[r.key(from, r.t[from].text)]
	}
	return nil
}

// promise is what the function of new Promise passes to its first parameter.
func (r *jsReader) promise(at, depth int) jsFlow {
	fn := r.at[at]
	if fn == nil || len(fn.params) == 0 || len(fn.params[0]) != 1 {
		return 0
	}
	return r.vars[jsVar{fn, "()" + fn.params[0][0]}]
}

// chainStart walks back from the bracket of a call to the first token of the value it is called on.
func (r *jsReader) chainStart(i int) int {
	for low := i - jsMaxChain; i > max(0, low) && r.steps <= r.max; {
		r.steps++
		switch p := i - 1; {
		case r.is(p, ")") || r.is(p, "]"):
			if r.t[p].pair < 0 {
				return i
			}
			i = r.t[p].pair
			if !r.is(i-1, ".") && !r.is(i-1, "?.") && !r.name(i-1) && !r.is(i-1, ")") && !r.is(i-1, "]") {
				return i
			}
		case r.name(p) && !jsWordsBeforeValue[r.t[p].text]:
			i = p
			if !r.is(i-1, ".") && !r.is(i-1, "?.") {
				return i
			}
		case r.is(p, "."), r.is(p, "?."):
			i = p
		default:
			return i
		}
	}
	return i
}

// give passes a value to the parameters of the functions.
func (r *jsReader) give(fns map[*jsFunc]bool, param int, f jsFlow) {
	if f == 0 {
		return
	}
	for fn := range fns {
		for j, names := range fn.params {
			if param < 0 || j == param {
				for _, n := range names {
					g := f
					if fn.object[j] && n != "env" {
						g &^= flowEnv // {url, env} of an object that holds the environment
					}
					r.taint(jsVar{fn, n}, g)
				}
			}
		}
	}
}

// readModules finds the names of modules and of exec.
func (r *jsReader) readModules() {
	set := func(at int, mod string, from, to int) {
		if to == from+1 {
			r.mods[r.key(at, r.t[from].text)] = mod
			return
		}
		if jsNetModules[mod] {
			for _, p := range r.split(from+1, to-1) { // {get, request: ask}, import {get as httpsGet}
				if p[0] < p[1] && r.name(p[0]) && jsNetMethods[r.t[p[0]].text] {
					r.fetches[r.key(at, r.t[p[1]-1].text)] = true
				}
			}
		}
		if mod != "child_process" {
			return
		}
		for _, p := range r.split(from+1, to-1) { // {exec, execSync: run}, import {exec as run}
			if p[0] < p[1] && r.name(p[0]) && (r.t[p[0]].text == "exec" || r.t[p[0]].text == "execSync") {
				r.runners[r.key(at, r.t[p[1]-1].text)] = true
			}
		}
	}
	for i := range r.t {
		switch {
		case r.is(i, "="):
			from := i - 1
			if r.is(from, "}") && r.t[from].pair >= 0 {
				from = r.t[from].pair
			}
			at := i + 1
			if r.word(at, "await") {
				at++
			}
			mod, next := r.module(at)
			switch {
			case mod == "child_process" && r.is(next, ".") && r.name(next+1) && r.name(i-1) && !r.is(next+2, "("):
				if n := r.t[next+1].text; n == "exec" || n == "execSync" {
					r.runners[r.key(i, r.t[i-1].text)] = true
				}
			case mod != "" && from >= 0 && next >= r.exprEnd(at) && !r.is(i-2, "."):
				set(i, mod, from, i)
			case r.name(i - 1):
				end := r.exprEnd(at)
				v := r.key(i, r.t[i-1].text)
				if r.is(i-2, ".") {
					v = jsVar{nil, "global." + r.t[i-1].text}
					if !r.word(i-3, "global") && !r.word(i-3, "globalThis") {
						continue
					}
				}
				if mod != "" && next == end { // global.x = child_process
					r.mods[v] = mod
				} else if mod == "child_process" && r.hiddenName(next) && r.t[next].pair+1 == end {
					r.hidden[v] = true
				}
				if parts := r.cut(at, end, "?", ":"); len(parts) == 3 { // client = secure ? https : http
					if m, n := r.module(parts[1][0]); jsNetModules[m] && n == parts[1][1] {
						r.mods[v] = m
					}
				}
				// run = promisify(exec), util.promisify(cp.exec)
				for j := at; j < end; j++ {
					if r.word(j, "promisify") && r.is(j+1, "(") && r.t[j+1].pair > 0 && r.isRunner(r.t[j+1].pair) {
						r.runners[r.key(i, r.t[i-1].text)] = true
					}
				}
			}
		case r.word(i, "import") && !r.is(i+1, "("):
			from := i + 1
			if r.is(from, "*") { // import * as cp from 'child_process'
				from += 2
			}
			if from >= len(r.t) {
				return
			}
			to := r.skip(from)
			if r.is(to, ",") && r.is(to+1, "{") { // import cp, {exec} from
				if end := r.skip(to + 1); r.word(end, "from") && end+1 < len(r.t) {
					mod := strings.TrimPrefix(r.t[end+1].text, "node:")
					set(i, mod, from, to)
					set(i, mod, to+1, end)
				}
				continue
			}
			if r.word(to, "from") && to+1 < len(r.t) && r.t[to+1].kind == 's' {
				set(i, strings.TrimPrefix(r.t[to+1].text, "node:"), from, to)
			}
		}
	}
}

// hiddenName reports whether i begins [x], where x is no fixed text or number.
func (r *jsReader) hiddenName(i int) bool {
	return r.is(i, "[") && r.t[i].pair > i+1 && !(r.t[i].pair == i+2 && (r.t[i+1].kind == 's' || r.t[i+1].kind == 'n'))
}

// runsHidden reports whether the call with the bracket at i calls a function of child_process whose name
// is worked out while it runs, with what an awaited call or a download gave.
func (r *jsReader) runsHidden(i int) bool {
	hidden := false
	switch {
	case r.is(i-1, "]") && r.t[i-1].pair > 0 && r.hiddenName(r.t[i-1].pair):
		mod, next := r.module(r.chainStart(r.t[i-1].pair))
		hidden = mod == "child_process" && next == r.t[i-1].pair
	case r.name(i-1) && !r.is(i-2, "."):
		hidden = r.hidden[r.key(i-1, r.t[i-1].text)]
	}
	args := r.split(i+1, r.t[i].pair)
	return hidden && len(args) > 0 && r.value(args[0][0], args[0][1], 0)&(flowAwait|flowWhole|flowEntry|flowMixed|flowEntryMixed) != 0
}

// isRunner reports whether the tokens before end name exec or execSync of child_process.
func (r *jsReader) isRunner(end int) bool {
	n := end - 1
	if !r.name(n) {
		return false
	}
	if !r.is(n-1, ".") {
		return r.runners[r.key(n, r.t[n].text)]
	}
	if t := r.t[n].text; t != "exec" && t != "execSync" {
		return false
	}
	return r.childProcess(n - 1)
}

func (r *jsReader) childProcess(dot int) bool {
	start := r.chainStart(dot)
	mod, next := r.module(start)
	return mod == "child_process" && next == dot
}

// printsEnv is flowEnv when the call with the bracket at i runs a program that prints the environment.
func (r *jsReader) printsEnv(i int) jsFlow {
	if i+2 < len(r.t) && r.t[i+1].kind == 's' && (r.is(i+2, ")") || r.is(i+2, ",")) {
		if cmds := shellCommands(r.t[i+1].text); len(cmds) > 0 && len(cmds[0]) == 1 && envPrinters[programName(cmds[0][0])] {
			return flowEnv
		}
	}
	return 0
}

// envPrinters print the environment when they get no argument.
var envPrinters = map[string]bool{"env": true, "printenv": true, "set": true, "export": true}

// jsSends are the methods that send their argument over the connection they are called on.
var jsSends = map[string]bool{"write": true, "end": true, "send": true}

// sent is the value that the call with the bracket at i sends to a server.
func (r *jsReader) sent(i int) jsFlow {
	if !r.name(i-1) || r.at[i-1] != nil {
		return 0
	}
	all := func() jsFlow { return r.value(i+1, r.t[i].pair, 0) }
	name := r.t[i-1].text
	if r.isRunner(i) { // exec('curl -d ' + JSON.stringify(process.env))
		for j := i + 1; j < r.t[i].pair; j++ {
			if r.t[j].kind == 's' && netProgramRE.MatchString(r.t[j].text) {
				return all()
			}
		}
		return 0
	}
	if !r.is(i-2, ".") && !r.is(i-2, "?.") {
		if mod := r.mods[r.key(i-1, name)]; jsNetModules[mod] || jsSources[name] && len(r.calls[r.key(i-1, name)]) == 0 {
			return all()
		}
		return 0
	}
	start := r.chainStart(i - 2)
	mod, next := r.module(start)
	if jsNetModules[mod] && next == i-2 && (jsNetMethods[name] || name == "put" || name == "patch") ||
		next == i-2 && r.name(start) && start == i-3 && jsSources[r.t[start].text] && jsNetMethods[name] {
		return all()
	}
	if jsSends[name] && r.value(start, i-2, 0)&flowWhole != 0 {
		return all()
	}
	return 0
}

var shellCommandFlag = regexp.MustCompile(`(?i)^(?:-[a-z]*c|/[ck]|-(?:command|encodedcommand|enc|e))$`)

// ran is the value that the call with the bracket at i runs as a command or as code.
func (r *jsReader) ran(i int) jsFlow {
	args := r.split(i+1, r.t[i].pair)
	if len(args) == 0 || !r.name(i-1) {
		return 0
	}
	first := func() jsFlow { return r.value(args[0][0], args[0][1], 0) }
	name, member := r.t[i-1].text, r.is(i-2, ".")
	switch {
	case name == "eval" && !member && len(r.calls[r.key(i-1, name)]) == 0:
		return first().asCode()
	case r.isRunner(i):
		return first()
	case name == "Function" && !member:
		return r.value(args[len(args)-1][0], args[len(args)-1][1], 0).asCode()
	case strings.HasPrefix(name, "runIn") && strings.HasSuffix(name, "Context"):
		if mod, _ := r.module(r.chainStart(i - 2)); mod == "vm" {
			return first().asCode()
		}
	case name == "spawn" || name == "spawnSync" || name == "execFile" || name == "execFileSync":
		if member && !r.childProcess(i-2) {
			return 0
		}
		for _, a := range args[1:] { // {shell: true}
			for j := a[0]; j+2 < a[1]; j++ {
				if r.is(a[0], "{") && r.word(j, "shell") && r.is(j+1, ":") && !r.word(j+2, "false") {
					return first()
				}
			}
		}
		if len(args) > 1 && r.t[args[0][0]].kind == 's' && jsShells[programName(r.t[args[0][0]].text)] && r.is(args[1][0], "[") {
			// Only what stands right behind -c is the command; the rest are its arguments.
			list := r.split(args[1][0]+1, args[1][1]-1)
			for k, e := range list {
				if t := r.t[e[0]]; t.kind == 's' && k+1 < len(list) && shellCommandFlag.MatchString(t.text) {
					return r.value(list[k+1][0], list[k+1][1], 0)
				}
			}
		}
	}
	return 0
}

// pass follows the values through every statement once.
func (r *jsReader) pass() {
	for _, f := range r.funcs {
		if !f.block {
			if g := r.value(f.start, f.end, 0); f.ret|g != f.ret {
				f.ret |= g
				r.changed = true
			}
		}
	}
	for i := range r.t {
		if r.steps > r.max {
			return
		}
		t := r.t[i]
		switch {
		case t.kind == 'i' && t.text == "return":
			if f := r.scope[i]; f != nil && i+1 < len(r.t) && !r.t[i+1].nl {
				if g := r.value(i+1, r.exprEnd(i+1), 0); f.ret|g != f.ret {
					f.ret |= g
					r.changed = true
				}
			}
		case t.kind == 'i' && (t.text == "of" || t.text == "in"):
			// for (const x of list)
			if r.t[i].kind != 'i' || i < 2 {
				continue
			}
			from, open := i-1, i-2
			if (r.is(from, "]") || r.is(from, "}")) && r.t[from].pair > 0 {
				from = r.t[from].pair
				open = from - 1
			}
			if r.word(open, "const") || r.word(open, "let") || r.word(open, "var") {
				open--
			}
			if !r.is(open, "(") || r.t[open].pair < 0 || !r.word(open-1, "for") && !r.word(open-1, "await") {
				continue
			}
			f := r.value(i+1, r.t[open].pair, 0)
			if !r.word(open-1, "await") { // for await reads the parts of one answer
				f = f.entry()
			}
			for _, n := range r.patternNames(from, i) {
				r.taint(r.key(i, n), f)
			}
		case t.kind == 'p' && (t.text == "=" || t.text == "+=" || t.text == "??=" || t.text == "||="):
			if r.name(i-1) && !r.is(i-2, ".") { // check = linuxCheck
				for g := range r.functions(i+1, r.exprEnd(i+1)) {
					r.bind(r.key(i, r.t[i-1].text), g)
				}
			}
			f := r.value(i+1, r.exprEnd(i+1), 0)
			if f == 0 {
				continue
			}
			if (r.is(i-1, "}") || r.is(i-1, "]")) && r.t[i-1].pair >= 0 && !r.name(r.t[i-1].pair-1) || r.is(i-1, "}") {
				from := r.t[i-1].pair + 1
				for _, n := range r.patternNames(from, i-1) {
					r.taint(r.key(i, n), f&^flowEnv)
				}
				if last := i - 2; f&flowEnv != 0 && r.is(last-1, "...") && last > from { // {A, ...rest}
					r.taint(r.key(i, r.t[last].text), flowEnv)
				}
				continue
			}
			if start := r.chainStart(i); r.name(start) {
				if n := r.t[start].text; n != "this" && n != "process" && n != "module" && n != "exports" {
					r.taint(r.key(start, n), f)
				} else if n == "this" && r.name(start+2) {
					r.taint(jsVar{nil, "this"}, f)
				}
			}
		case t.kind == 'p' && t.text == "(" && t.pair > i:
			r.call(i)
		}
	}
}

// call passes values into the functions that the call with the bracket at i names or takes.
func (r *jsReader) call(i int) {
	if !r.name(i-1) || jsNotNames[r.t[i-1].text] || r.at[i-1] != nil || r.word(i-2, "function") {
		return
	}
	args, name := r.split(i+1, r.t[i].pair), r.t[i-1].text
	if len(args) == 0 {
		return
	}
	member := r.is(i-2, ".") || r.is(i-2, "?.")
	v := r.key(i-1, name)
	if member {
		v = jsVar{nil, name}
	}
	fns := r.calls[v]
	for j, a := range args {
		if len(fns) > 0 {
			r.give(fns, j, r.value(a[0], a[1], 0))
			for g := range r.functions(a[0], a[1]) { // a callback
				for fn := range fns {
					if j < len(fn.params) && len(fn.params[j]) == 1 {
						r.bind(jsVar{fn, fn.params[j][0]}, g)
					}
				}
			}
		}
	}
	if !member {
		if r.isRunner(i) {
			for _, a := range args[1:] {
				r.give(r.functions(a[0], a[1]), -1, r.printsEnv(i))
			}
			return
		}
		if v.scope != nil && len(fns) == 0 { // resolve(x) of a Promise
			r.taint(jsVar{v.scope, "()" + name}, r.value(args[0][0], args[0][1], 0))
		}
		if (jsSources[name] || r.fetches[v]) && len(fns) == 0 {
			for _, a := range args {
				r.give(r.functions(a[0], a[1]), -1, r.fetched(i))
			}
		}
		return
	}
	if r.isRunner(i) { // exec('env', (err, out) => ...)
		for _, a := range args[1:] {
			r.give(r.functions(a[0], a[1]), -1, r.printsEnv(i))
		}
		return
	}
	start := r.chainStart(i - 2)
	if mod, next := r.module(start); jsNetModules[mod] && next == i-2 && jsNetMethods[name] {
		for _, a := range args {
			r.give(r.functions(a[0], a[1]), -1, r.fetched(i))
		}
		return
	}
	if name == "push" || name == "unshift" || name == "add" {
		if r.name(start) && start == i-3 {
			r.taint(r.key(start, r.t[start].text), r.value(i+1, r.t[i].pair, 0))
		}
		return
	}
	for _, a := range args {
		if g := r.functions(a[0], a[1]); len(g) > 0 {
			f := r.value(start, i-2, 0)
			if jsEach[name] {
				r.give(g, 0, f.entry())
			} else {
				r.give(g, -1, f)
			}
			// .then(resolve)
		} else if a[1] == a[0]+1 && r.name(a[0]) && name == "then" {
			if k := r.key(a[0], r.t[a[0]].text); k.scope != nil {
				r.taint(jsVar{k.scope, "()" + k.name}, r.value(start, i-2, 0))
			}
		}
	}
}

// jsFlows are the offsets of the calls that jsFollow looks for; -1 when there is none.
type jsFlows struct {
	runs      int // runs downloaded text as a command or as code
	inCommand int // puts an entry of a downloaded list into a command
	sendsEnv  int // sends the whole environment to a server
	hidden    int // runs a program through a function whose name the text does not say
}

// jsFollow reads one JavaScript text, and takes the work from budget.
func jsFollow(src string, budget *int) jsFlows {
	out := jsFlows{-1, -1, -1, -1}
	if !strings.Contains(src, "exec") && !strings.Contains(src, "eval") && !strings.Contains(src, "Function") &&
		!strings.Contains(src, "spawn") && !strings.Contains(src, "runIn") && !strings.Contains(src, "env") && !strings.Contains(src, "child_process") {
		return out
	}
	*budget -= len(src)
	if *budget <= 0 {
		return out
	}
	r := newJSReader(src, min(jsMaxSteps, *budget))
	if r == nil {
		return out
	}
	defer func() { *budget -= r.steps }()
	r.readModules()
	for range jsMaxPasses {
		r.changed = false
		r.pass()
		if !r.changed || r.steps > r.max {
			break
		}
	}
	*budget -= r.steps
	r.steps = 0
	for i := range r.t {
		if r.steps > r.max {
			break
		}
		if !r.is(i, "(") || r.t[i].pair < 0 || i == 0 {
			continue
		}
		if out.hidden < 0 && r.runsHidden(i) {
			out.hidden = r.t[i-1].pos
		}
		f := r.ran(i)
		if out.runs < 0 && f&(flowWhole|flowEntry) != 0 {
			out.runs = r.t[i-1].pos
		}
		if out.inCommand < 0 && f&flowEntryMixed != 0 {
			out.inCommand = r.t[i-1].pos
		}
		if out.sendsEnv < 0 && r.sent(i)&flowEnv != 0 {
			out.sendsEnv = r.t[i-1].pos
		}
	}
	return out
}
