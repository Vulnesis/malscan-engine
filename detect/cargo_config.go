package detect

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A build script that writes a cargo config hijacks later builds. Many honest ones only mention the
// path: in a comment, a help text, a rerun-if-changed list, or code that reads it. When every use of the path
// is one of those there is no finding. A call that writes the file is evidence (cargo_write.go). Everything
// between the two is for a person to judge. The path is followed through names, functions and collections.

// CargoConfigUseID marks a build script that does more with the path of a cargo config than reading or
// naming it, and in which no call is found that writes the file. It is a trigger: it publishes nothing and
// blocks nothing. NeedsReview returns it.
const CargoConfigUseID = "CARGO-CONFIG-USE"

const (
	cargoConfig = 1 << iota // the path of a cargo config
	cargoHome               // the folder that holds it
	cargoFile               // the name of the file in that folder
)

var (
	cargoPathRE = regexp.MustCompile(`\.cargo[/\\]{1,2}config(?:\.toml)?\b`)
	cargoHomeRE = regexp.MustCompile(`\.cargo[/\\]*(?:$|\{)|CARGO_HOME`)
	cargoFileRE = regexp.MustCompile(`(?:^|[/\\])config(?:\.toml)?$`)
	// rustReadOnlyRE is a chain, without spaces, that opens a file for reading.
	rustReadOnlyRE = regexp.MustCompile(`^(?:std::)?(?:fs::)?(?:OpenOptions::new|File::options)\(\)(?:\.read\(true\))+$`)
	// cargoWriteCallRE finds a call that writes a file.
	cargoWriteCallRE = regexp.MustCompile(`(?:fs::write|\.write\s*\(|OpenOptions|File::create|write_to_path)`)
	rustHoleRE       = regexp.MustCompile(`\{([A-Za-z_]\w*)[:}]`)
)

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

var (
	// Functions that hand their argument on, as "Type::name" or a name of the prelude.
	rustPassFns = wordSet(`Some Ok Err Path::new PathBuf::from OsStr::new OsString::from String::from Box::new Arc::new
		Rc::new Vec::from env::var env::var_os fs::canonicalize iter::once Error::new Error::other`)
	// Functions that only read the file they are given.
	rustReadFns = wordSet(`fs::read fs::read_to_string fs::metadata fs::symlink_metadata fs::exists File::open`)
	// Methods whose result still holds what they are called on, or what they are given.
	rustPassMethods = wordSet(`clone to_path_buf to_str to_string to_string_lossy to_owned into into_owned as_path as_ref
		as_os_str as_str as_deref into_os_string into_string unwrap unwrap_or unwrap_or_else unwrap_or_default expect ok
		ok_or ok_or_else display iter into_iter chain rev enumerate skip take collect cloned copied parent canonicalize
		join with_extension with_file_name or or_else get first last next peekable zip trim as_bytes flatten strip_prefix
		and_then map filter filter_map flat_map find inspect map_err context with_context values file_name as_slice to_vec pop`)
	// Methods that only ask something about what they are called on.
	rustAskMethods = wordSet(`exists is_file is_dir is_symlink try_exists metadata symlink_metadata is_some is_none
		is_ok is_err is_empty len starts_with ends_with contains contains_key eq ne is_absolute is_relative count any all
		position is_some_and is_ok_and for_each sort dedup clear retain`)
	// Methods whose argument is a question or a message.
	rustAskArgs = wordSet(`expect context with_context contains contains_key starts_with ends_with eq ne get any all position
		filter find inspect is_some_and is_ok_and for_each retain strip_prefix`)
	// Methods and macros that compare a value with another one.
	rustCompares = wordSet(`contains contains_key starts_with ends_with eq ne get position find strip_prefix matches assert_eq
		assert_ne debug_assert_eq debug_assert_ne`)
	// Methods that call what they are given with what they are called on.
	rustCallMethods = wordSet(`and_then map filter filter_map flat_map find inspect map_err any all position is_some_and is_ok_and
		for_each retain`)
	rustAddMethods  = wordSet(`push push_str push_back extend insert set_file_name`)
	rustPassMacros  = wordSet(`format vec concat dbg format_args`)
	rustPrintMacros = wordSet(`println print eprintln eprint panic assert assert_eq assert_ne debug_assert debug_assert_eq
		debug_assert_ne warn info error debug trace bail ensure anyhow todo unimplemented unreachable include_str include_bytes
		matches env option_env cfg`)
	// What a path into the standard library starts with.
	rustStdNames = wordSet(`std core alloc fs_err fs io env path ffi iter`)
	// Crates whose own macros are in that list.
	rustPrintCrates = wordSet(`anyhow eyre color_eyre log tracing`)
	rustKeywords    = wordSet(`let if else match while for in return break continue loop unsafe move mut ref as fn const static
		use impl trait struct enum mod where async await dyn pub type`)
)

// rustTok is an identifier or number (i), a string (s), or a mark; match is the partner of a bracket,
// and the bars around the parameters of a closure count as brackets.
type rustTok struct {
	kind   byte // i, s, l (character), p (mark), o (opens), c (closes)
	text   string
	match  int
	parent int  // the bracket around it, or -1
	fn     int  // the function around it, or 0
	macro  bool // inside a macro that is not known, which can do anything with its text
}

type rustFn struct {
	params []string // the names that each parameter binds, joined by spaces
	body   bool
	plain  bool // called by its name alone: not in a module, a type or a trait
	scope  int
}

type rustName struct {
	fn   int // 0 for the whole script
	name string
}

type rustReader struct {
	toks   []rustTok
	left   int // the work that may still be done
	fns    map[string][]rustFn
	other  map[string]bool   // known names that stand for something else here
	macros map[string]bool   // macros that this script defines or imports
	std    map[string]bool   // names imported from the standard library
	vars   map[string]bool   // names bound to a value that is no closure
	lends  bool              // the script hands out references that can be written through
	refs   map[string]bool   // names that hold such a reference
	bound  []bool            // tokens of a pattern or of a parameter list
	owned  map[rustName]bool // variables that are no reference to another one
	lost   map[int]byte      // parts of the path that went somewhere unknown, by function
	bodies map[int]int       // the opening bracket of a function body, and its function
	names  []string          // function names by number
	held   map[rustName]byte
	uses   map[rustName][]int
	queue  []int
	kept   bool
	ready  bool // the script is read as far as its functions and names
	cut    bool // the text ends inside a string or a comment
	writes bool // the script has a call that writes a file
	opens  bool // other files, or another current folder, take part in the script
	traits bool // types or traits of other files or crates are imported
	globs  bool // all names of another file or crate are imported
	joins  bool // what is lost in one function counts with what is lost in another
}

// cargoWork is how many tokens are read to follow the names of one script, counting repeats. When that is
// not enough the finding is kept.
const cargoWork = 2 << 20

// cargoTextLimit is the longest script that is read. In a longer one, naming the path is enough.
const cargoTextLimit = 1 << 20

// cargoConfigUse reports whether Rust source uses the path of a cargo config for more than reading or
// naming it, and whether a call in it writes the file.
func cargoConfigUse(src string) (used, written bool) {
	if len(src) > cargoTextLimit {
		return cargoPathRE.MatchString(src) || cargoFileRE.MatchString(src) && cargoHomeRE.MatchString(src), false
	}
	r := newRustReader()
	used = r.used(src)
	if r.ready {
		r.left = cargoWork
		var own bool
		written, own = r.writesCargoConfig()
		used = used || own
	}
	return used || written, written
}

func newRustReader() *rustReader {
	return &rustReader{left: cargoWork, fns: map[string][]rustFn{}, other: map[string]bool{}, macros: map[string]bool{}, std: map[string]bool{},
		vars: map[string]bool{}, owned: map[rustName]bool{}, refs: map[string]bool{}, lost: map[int]byte{}, bodies: map[int]int{},
		names: []string{""}, held: map[rustName]byte{}, uses: map[rustName][]int{}}
}

// used reports whether a use of the path is not known to be harmless.
func (r *rustReader) used(src string) bool {
	if !strings.Contains(src, "config") || !strings.Contains(strings.ToLower(src), "cargo") {
		return false
	}
	r.tokens(src + "\n")
	if r.cut && cargoPathRE.MatchString(src) {
		return true
	}
	seen := byte(0)
	for i := range r.toks {
		if b := rustLiteralBits(r.toks[i]); b != 0 {
			seen |= b
			r.queue = append(r.queue, i)
		}
	}
	if seen&cargoConfig == 0 && seen&(cargoHome|cargoFile) != cargoHome|cargoFile {
		return false
	}
	if !r.brackets() {
		return true // not Rust, or cut off
	}
	r.bound = make([]bool, len(r.toks))
	r.importsTypes()
	r.writes = cargoWriteCallRE.MatchString(src)
	r.joins = r.writes && seen&cargoConfig != 0
	r.declarations()
	r.bindings()
	r.ready = r.left > 0
	if r.opens && r.writes && seen&cargoConfig != 0 {
		return true
	}
	for i, t := range r.toks {
		switch t.kind {
		case 'i':
			if r.bound[i] && r.other[t.text] {
				r.uses[rustName{0, t.text}] = append(r.uses[rustName{0, t.text}], i)
			} else if name, ok := r.useOf(i); ok {
				r.uses[name] = append(r.uses[name], i)
				if name.fn != 0 {
					name.fn = 0
					r.uses[name] = append(r.uses[name], i)
				}
			}
		case 's':
			for _, m := range rustHoleRE.FindAllStringSubmatch(t.text, -1) {
				r.uses[rustName{t.fn, m[1]}] = append(r.uses[rustName{t.fn, m[1]}], i)
				if t.fn != 0 {
					r.uses[rustName{0, m[1]}] = append(r.uses[rustName{0, m[1]}], i)
				}
			}
		}
	}
	for len(r.queue) > 0 && !r.kept && r.left > 0 {
		i := r.queue[len(r.queue)-1]
		r.queue = r.queue[:len(r.queue)-1]
		r.follow(i)
	}
	return r.kept || r.left <= 0
}

func rustLiteralBits(t rustTok) (b byte) {
	switch {
	case t.kind == 'i' && t.text == "cargo_home":
		return cargoHome
	case t.kind != 's':
		return 0
	case cargoPathRE.MatchString(t.text):
		b = cargoConfig
	}
	if cargoHomeRE.MatchString(t.text) {
		b |= cargoHome
	}
	if cargoFileRE.MatchString(t.text) {
		b |= cargoFile
	}
	return b
}

// tokens splits the source, without its comments.
func (r *rustReader) tokens(src string) {
	add := func(kind byte, text string) {
		r.toks = append(r.toks, rustTok{kind: kind, text: text, match: -1, parent: -1})
	}
	for i := 0; i < len(src); {
		c := src[i]
		if strings.HasPrefix(src[i:], "//") {
			end := strings.IndexByte(src[i:], '\n')
			if end < 0 {
				return
			}
			i += end
			continue
		}
		if strings.HasPrefix(src[i:], "/*") {
			depth, j := 1, i+2
			for j < len(src) && depth > 0 {
				switch {
				case strings.HasPrefix(src[j:], "/*"):
					depth, j = depth+1, j+2
				case strings.HasPrefix(src[j:], "*/"):
					depth, j = depth-1, j+2
				default:
					j++
				}
			}
			r.cut = r.cut || depth > 0
			i = min(j, len(src))
			continue
		}
		if end := skipRustLiteral(src, i); end > i {
			r.cut = r.cut || end >= len(src)
			if c != '\'' {
				text := strings.TrimLeft(src[i:end], "r#")
				add('s', strings.TrimSuffix(strings.TrimPrefix(strings.TrimRight(text, "#"), `"`), `"`))
			} else {
				add('l', "")
			}
			i = end
			continue
		}
		switch {
		case isWordChar(c) || c >= utf8.RuneSelf:
			j := i
			for j < len(src) && (isWordChar(src[j]) || src[j] >= utf8.RuneSelf) {
				j++
			}
			if w := src[i:j]; j < len(src) && (src[j] == '"' || src[j] == '#') && (w == "b" || w == "br" || w == "c" || w == "cr") {
				i += len(w) - strings.Count(w, "r") // the prefix of a string
				continue
			}
			add('i', src[i:j])
			i = j
		case strings.IndexByte("([{", c) >= 0:
			add('o', src[i:i+1])
			i++
		case strings.IndexByte(")]}", c) >= 0:
			add('c', src[i:i+1])
			i++
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		default:
			n := 1
			if i+1 < len(src) {
				switch src[i : i+2] {
				case "::", "=>", "->", "==", "!=", "<=", ">=", "&&", "||", "..", "+=":
					n = 2
				}
			}
			add('p', src[i:i+n])
			i += n
		}
	}
}

func (r *rustReader) is(i int, text string) bool {
	return i >= 0 && i < len(r.toks) && r.toks[i].text == text && r.toks[i].kind != 's'
}

func (r *rustReader) kind(i int) byte {
	if i < 0 || i >= len(r.toks) {
		return 0
	}
	return r.toks[i].kind
}

// ident reports whether the token is a name and no keyword.
func (r *rustReader) ident(i int) bool {
	return r.kind(i) == 'i' && !rustKeywords[r.toks[i].text] && (r.toks[i].text[0] > '9' || r.is(i-1, "."))
}

// brackets finds the partner of each bracket and what is around each token.
func (r *rustReader) brackets() bool {
	for i := 0; i < len(r.toks); i++ {
		if !r.is(i, "|") {
			continue
		}
		p := i - 1
		if p >= 0 && !r.is(p, "move") && !r.is(p, "=") && !r.is(p, "=>") && !r.is(p, ",") && !r.is(p, ";") && !r.is(p, "return") && r.kind(p) != 'o' {
			continue
		}
		depth := 0
		for j := i + 1; j < min(len(r.toks), i+400); j++ {
			if r.left--; r.kind(j) == 'o' {
				depth++
			} else if r.kind(j) == 'c' {
				if depth--; depth < 0 {
					break
				}
			} else if r.is(j, "=>") || r.is(j, ";") {
				break // not the parameters of a closure
			} else if depth == 0 && r.is(j, "|") {
				r.toks[i].kind, r.toks[j].kind = 'o', 'c'
				i = j
				break
			}
		}
	}
	partner := map[string]string{")": "(", "]": "[", "}": "{", "|": "|"}
	var open []int
	for i := range r.toks {
		t := &r.toks[i]
		if t.kind == 'c' {
			if len(open) == 0 || r.toks[open[len(open)-1]].text != partner[t.text] {
				return false
			}
			o := open[len(open)-1]
			open = open[:len(open)-1]
			t.match, r.toks[o].match = o, i
		}
		if len(open) > 0 {
			t.parent = open[len(open)-1]
		}
		if t.kind == 'o' {
			open = append(open, i)
		}
	}
	return len(open) == 0
}

// declarations collects the functions, macros and imports of the script.
func (r *rustReader) declarations() {
	for i := 0; i < len(r.toks) && r.left > 0; i++ {
		switch {
		case r.is(i, "fn") && r.kind(i+1) == 'i':
			j := r.afterTypes(i + 2)
			if !r.is(j, "(") {
				continue
			}
			f := rustFn{scope: len(r.names), params: r.params(j)}
			up := r.toks[i].parent
			f.plain = up < 0 || r.bodies[up] != 0
			name := r.toks[i+1].text
			r.names = append(r.names, name)
			r.mark(j, r.toks[j].match)
			for j = r.toks[j].match + 1; j < len(r.toks) && !r.is(j, "{") && !r.is(j, ";") && r.kind(j) != 'c'; j++ {
				r.left--
				r.lends = r.lends || r.is(j, "mut")
				if r.kind(j) == 'o' {
					j = r.toks[j].match
				}
			}
			if r.is(j, "{") {
				f.body, r.bodies[j] = true, f.scope
			}
			r.fns[name] = append(r.fns[name], f)
		case r.is(i, "mut") && (r.is(i-1, "&") || r.is(i-2, "'")):
			for j := i - 1; j > max(0, i-20) && !r.is(j, ";"); j-- { // the name before the type
				if r.left--; r.is(j, ":") {
					r.refs[r.toks[j-1].text] = true
					break
				}
			}
		case r.kind(i) == 'i' && (strings.Contains(r.toks[i].text, "_mut") || r.is(i, "by_ref")):
			r.lends = true
		case (r.is(i, "const") || r.is(i, "static")) && r.kind(i+1) == 'i' && !r.is(i-1, "'"):
			r.other[r.toks[i+1].text] = true
		case r.is(i, "set_current_dir"), r.is(i, "include") && r.is(i+1, "!"), r.is(i, "macro_use") && !r.printMacros(i):
			r.opens = true
		case r.is(i, "macro_rules") && r.is(i+1, "!") && r.kind(i+3) == 'o':
			r.macros[r.toks[i+2].text] = true
		case (r.is(i, "mod") || r.is(i, "struct") || r.is(i, "enum") || r.is(i, "trait") || r.is(i, "type") || r.is(i, "crate")) && r.kind(i+1) == 'i':
			r.other[r.toks[i+1].text] = true
			if r.is(i, "crate") && r.is(i+2, "as") {
				r.other[r.text(i+3)] = true
			}
		case r.is(i, "use") && r.kind(i+1) == 'i' || r.is(i, "use") && r.is(i+1, "::"):
			first := i + 1
			if r.is(first, "::") {
				first++
			}
			std := r.is(first, "std") || r.is(first, "fs_err")
			for i = first; i < len(r.toks) && !r.is(i, ";"); i++ {
				if r.kind(i) != 'i' {
					continue
				}
				if r.is(i, "as") && !(r.is(i-1, "fs_err") && r.is(i+1, "fs")) && r.kind(i+1) == 'i' {
					i++
					r.other[r.toks[i].text], r.macros[r.toks[i].text] = true, true
				} else if rustPrintCrates[r.text(first)] && (i == first || rustPrintMacros[r.toks[i].text]) {
					continue
				} else if std {
					r.std[r.toks[i].text] = true
				} else {
					r.other[r.toks[i].text] = true
					r.macros[r.toks[i].text] = r.macros[r.toks[i].text] || !r.is(i+1, "::")
				}
			}
		}
	}
	// The function around each token.
	at := []int{0}
	for i := range r.toks {
		if f := r.bodies[i]; f != 0 {
			at = append(at, f)
		}
		r.toks[i].fn = at[len(at)-1]
		if t := r.toks[i]; t.kind == 'c' && r.bodies[t.match] != 0 {
			at = at[:len(at)-1]
		}
	}
}

// importsTypes finds the use lines that take a name with a capital letter, or all names, from another file or
// from a crate that is not known.
func (r *rustReader) importsTypes() {
	known := wordSet(`std core alloc fs_err`)
	for name := range rustPrintCrates {
		known[name] = true
	}
	for i := range r.toks {
		if r.is(i, "mod") || r.is(i, "as") {
			delete(known, r.text(i+1)) // another thing of that name
		}
	}
	for i := 0; i < len(r.toks) && r.left > 0; i++ {
		if !r.is(i, "use") || r.is(i+1, "<") {
			continue
		}
		root, group := "", r.toks[i].parent
		for i++; i < len(r.toks) && !r.is(i, ";"); i++ {
			r.left--
			t := r.toks[i]
			switch {
			case root == "" && t.kind == 'o':
				group = i
			case t.kind == 'p' && t.text == "," && t.parent == group:
				root = ""
			case root == "" && t.kind == 'i' && t.text != "self" && t.text != "super" && t.text != "crate":
				root = t.text
			case root == "" || known[root]:
			case t.kind == 'p' && t.text == "*":
				r.traits, r.globs = true, true
			case t.kind == 'i' && unicode.IsUpper([]rune(t.text)[0]):
				r.traits = true
			}
		}
	}
}

// printMacros reports whether the macro_use at i is for a crate that only prints.
func (r *rustReader) printMacros(i int) bool {
	for ; i < len(r.toks) && !r.is(i, "mod") && !r.is(i, ";"); i++ {
		if r.left--; r.is(i, "crate") {
			return rustPrintCrates[r.text(i+1)]
		}
	}
	return false
}

// afterTypes returns the index after <...> at i, or i.
func (r *rustReader) afterTypes(i int) int {
	if !r.is(i, "<") {
		return i
	}
	for j, depth := i, 0; j < len(r.toks); j++ {
		if r.left--; r.is(j, "<") {
			depth++
		} else if r.is(j, ">") {
			if depth--; depth == 0 {
				return j + 1
			}
		} else if r.is(j, ";") || r.is(j, "{") {
			break
		}
	}
	return i
}

// params returns the name of each parameter in the bracket at open; a pattern has none, or its names.
func (r *rustReader) params(open int) []string {
	var out []string
	name, typed, depth := "", false, 0
	for i := open + 1; i <= r.toks[open].match; i++ {
		r.left--
		t := r.toks[i]
		switch {
		case i == r.toks[open].match || t.text == "," && depth <= 0 && t.kind == 'p' && t.parent == open:
			if name != "" || i < r.toks[open].match {
				out = append(out, strings.TrimSpace(name))
			}
			name, typed, depth = "", false, 0
		case t.kind == 'p' && t.text == "<":
			depth++
		case t.kind == 'p' && t.text == ">":
			depth--
		case t.kind == 'p' && t.text == ":" && t.parent == open:
			typed = true
		case !typed && r.ident(i):
			name += " " + t.text
		}
	}
	return out
}

// useOf returns the name under which the token at i is followed: a variable, or a function's result as
// "name()".
func (r *rustReader) useOf(i int) (rustName, bool) {
	t := r.toks[i]
	if !r.ident(i) || r.bound[i] || r.is(i+1, "::") && !r.is(i+2, "<") || r.is(i+1, "!") || r.is(i-1, "fn") {
		return rustName{}, false
	}
	call, field := r.is(i+1, "(") || r.is(i+1, "::"), r.is(i-1, ".")
	if field && !call || r.is(i+1, ":") {
		return rustName{}, false // the name of a field
	}
	if call && (field || len(r.fns[t.text]) > 0) {
		return rustName{0, t.text + "()"}, true
	}
	return rustName{t.fn, t.text}, true
}

func (r *rustReader) bits(i int) byte {
	b := rustLiteralBits(r.toks[i])
	if r.toks[i].kind == 's' {
		for _, m := range rustHoleRE.FindAllStringSubmatch(r.toks[i].text, -1) {
			b |= r.held[rustName{r.toks[i].fn, m[1]}] | r.held[rustName{0, m[1]}]
		}
		return whole(b)
	}
	if name, ok := r.useOf(i); ok {
		b |= r.held[name]
		name.fn = 0
		b |= r.held[name]
	}
	return whole(b)
}

// whole adds the path to a value that holds both the folder and the file name.
func whole(b byte) byte {
	if b&(cargoHome|cargoFile) == cargoHome|cargoFile {
		b |= cargoConfig
	}
	return b
}

func (r *rustReader) bitsIn(from, to int) (b byte) {
	for i := max(from, 0); i < min(to, len(r.toks)); i++ {
		if r.left--; r.kind(i) == 's' || r.kind(i) == 'i' {
			b |= r.bits(i)
		}
	}
	return whole(b)
}

// hold records what a name holds, and queues its uses when that is new.
func (r *rustReader) hold(fn int, name string, b byte) {
	key := rustName{fn, name}
	if b = whole(b | r.held[key]); b == r.held[key] {
		return
	}
	r.held[key] = b
	r.left -= 4 + len(r.uses[key])
	r.queue = append(r.queue, r.uses[key]...)
	if fn != 0 && len(r.fns[name]) > 0 {
		r.hold(0, name+"()", b)
	}
}

func (r *rustReader) holdAll(fn int, from, to int, b byte) {
	for i := from; i < to; i++ {
		if r.left--; r.ident(i) && !r.is(i+1, "::") && !r.is(i+1, "(") {
			r.hold(fn, r.toks[i].text, b)
		}
	}
}

// lose records a value that goes where it is not followed.
func (r *rustReader) lose(fn int, b byte) {
	if r.joins {
		fn = 0
	}
	r.lost[fn] = whole(r.lost[fn] | b)
	r.kept = r.kept || r.lost[fn]&cargoConfig != 0
}

func (r *rustReader) mark(from, to int) {
	for i := max(from, 0); i < min(to, len(r.toks)); i++ {
		r.left--
		r.bound[i] = true
	}
}

// bindings marks the tokens that give a name to a value, and collects what is known about those names.
func (r *rustReader) bindings() {
	for i := range r.toks {
		p := r.toks[i].parent
		if p < 0 {
			continue
		}
		r.toks[i].macro = r.toks[p].macro
		if name := r.text(p - 2); r.is(p-1, "!") && r.kind(p-2) == 'i' && name != "cfg_if" && (r.macros[name] || !rustPrintMacros[name] && !rustPassMacros[name]) {
			r.toks[i].macro = true
		}
	}
	for i := 0; i < len(r.toks) && r.left > 0; i++ {
		t := r.toks[i]
		switch {
		case t.macro:
		case t.kind == 'i' && t.text == "let":
			j := i + 1
			for ; j < len(r.toks) && r.kind(j) != 'c' && !r.is(j, "=") && !r.is(j, ";"); j++ {
				if r.left--; r.kind(j) == 'o' {
					j = r.toks[j].match
				}
			}
			r.mark(i+1, j)
			name := i + 1
			if r.is(name, "mut") {
				name++
			}
			// The value of an owned variable takes no reference to another one.
			owned := r.is(i+1, "mut") && !r.lends && (r.is(name+1, "=") || r.is(name+1, ":"))
			if r.is(j+2, ";") { // another name for the same value
				owned = false
			}
			for k := name + 1; k < len(r.toks) && !r.is(k, ";") && r.toks[k].parent >= t.parent; k++ {
				if r.left--; r.is(k, "mut") || r.refs[r.toks[k].text] || r.is(k, "entry") || r.is(k, "lock") {
					owned, r.refs[r.text(name)] = false, true
					break
				}
			}
			if key := (rustName{t.fn, r.text(name)}); owned {
				if _, seen := r.owned[key]; !seen {
					r.owned[key] = true
				}
			} else {
				for k := i + 1; k < j; k++ {
					r.owned[rustName{t.fn, r.toks[k].text}] = false
				}
			}
		case t.kind == 'i' && t.text == "for" && !r.is(i+1, "<"):
			j := i + 1
			for ; j < len(r.toks) && r.kind(j) != 'c' && !r.is(j, "in") && !r.is(j, "{") && !r.is(j, ";"); j++ {
				if r.left--; r.kind(j) == 'o' {
					j = r.toks[j].match
				}
			}
			if r.is(j, "in") {
				r.mark(i+1, j)
			}
		case t.kind == 'o' && t.text == "|":
			r.mark(i+1, t.match)
		case t.kind == 'p' && t.text == "=>":
			for j := i - 1; j > t.parent; j-- {
				if r.kind(j) == 'c' {
					if r.is(j, "}") && !r.is(j+1, "=>") {
						r.unmarkGuard(j, i)
						break
					}
					r.mark(r.toks[j].match, j+1)
					j = r.toks[j].match
					continue
				}
				if r.is(j, ",") {
					break
				}
				r.mark(j, j+1)
				if r.is(j, "if") {
					r.unmark(j, i)
				}
			}
		}
	}
	for i := range r.toks {
		if !r.bound[i] || !r.ident(i) || r.is(i+1, "(") || r.is(i+1, "::") {
			continue
		}
		r.vars[r.toks[i].text] = true
		if !r.is(i-1, "mut") || !r.is(i-2, "let") {
			r.owned[rustName{r.toks[i].fn, r.toks[i].text}] = false
		}
	}
	for _, fns := range r.fns {
		for _, f := range fns {
			for _, p := range strings.Fields(strings.Join(f.params, " ")) {
				r.owned[rustName{f.scope, p}] = false
			}
		}
	}
}

// unmark takes back the marks of a match guard, which is no pattern.
func (r *rustReader) unmark(from, to int) {
	for i := from; i < to; i++ {
		r.left--
		r.bound[i] = false
	}
}

// unmarkGuard does so when the block that ends at i can be part of a guard before the arrow at to.
func (r *rustReader) unmarkGuard(i, to int) {
	for j := i; j > r.toks[to].parent && !r.is(j, ",") && !r.is(j, ";") && !r.is(j, "=>"); j-- {
		if r.left--; r.kind(j) == 'c' {
			j = r.toks[j].match
		} else if r.is(j, "if") {
			r.unmark(j, to)
			return
		}
	}
}

func (r *rustReader) text(i int) string {
	if i < 0 || i >= len(r.toks) {
		return ""
	}
	return r.toks[i].text
}

// pathStart returns the first token of a::b::c that ends at i.
func (r *rustReader) pathStart(i int) int {
	for r.is(i-1, "::") && r.kind(i-2) == 'i' {
		r.left--
		i -= 2
	}
	return i
}

// chainStart returns the first token of the chain of fields and calls that ends at i, or -1.
func (r *rustReader) chainStart(i int) int {
	for i >= 0 && r.left > 0 {
		r.left--
		for r.is(i, "?") {
			i--
		}
		for r.is(i, ")") || r.is(i, "]") {
			o := r.toks[i].match
			if i = o - 1; r.is(i, "!") {
				i--
			}
			if !r.ident(i) && !r.is(i, ")") && !r.is(i, "]") && !r.is(i, "?") {
				return o // a tuple or an array
			}
			for r.is(i, "?") {
				i--
			}
		}
		if r.kind(i) == 's' {
			return i
		}
		if r.kind(i) != 'i' {
			return -1
		}
		if i = r.pathStart(i); !r.is(i-1, ".") {
			return i
		}
		i -= 2
	}
	return -1
}

// segment returns the end of the text from i to the next comma, semicolon or arm in the same brackets.
func (r *rustReader) segment(i int) int {
	for ; i < len(r.toks) && r.kind(i) != 'c' && !r.is(i, ",") && !r.is(i, ";") && !r.is(i, "=>"); i++ {
		if r.left--; r.kind(i) == 'o' {
			i = r.toks[i].match
		}
	}
	return i
}

// follow finds out where the value at token i goes. It ends when the value is only read or printed, or
// when a name holds it whose uses are followed in turn. Everything else loses the value.
func (r *rustReader) follow(i int) {
	b, fn := r.bits(i), r.toks[i].fn
	if r.bound[i] || r.is(i-1, "fn") {
		if r.kind(i) == 'i' && r.other[r.toks[i].text] {
			b = r.held[rustName{0, r.toks[i].text}] // a constant
		}
		if r.writes && r.bound[i] {
			r.lose(fn, b) // a pattern that a value is compared with
		}
		return
	}
	if b == 0 {
		return
	}
	if r.toks[i].macro {
		r.lose(fn, b)
		return
	}
	s, e := i, i+1
	if r.kind(i) == 'i' {
		if _, ok := r.useOf(i); !ok && r.is(i+1, ":") {
			return // the name of a field
		}
		if s = r.pathStart(i); r.is(s-1, ".") {
			s = r.chainStart(i)
		}
	}
	for s >= 0 && !r.kept && r.left > 0 {
		r.left -= 4
		var done bool
		if s, e, b, done = r.after(s, e, b); done {
			return
		}
		if s < 0 {
			break
		}
		if s, e, b, done = r.around(s, e, b); done {
			return
		}
	}
	r.lose(fn, b)
}

// after reads what follows the value in tokens s to e: calls on it, fields, sums and comparisons. A
// negative s means that the value is lost.
func (r *rustReader) after(s, e int, b byte) (int, int, byte, bool) {
	for r.left > 0 {
		r.left--
		switch {
		case r.is(e, "?"):
			e++
		case r.is(e, "["), r.is(e, "("):
			b |= r.bitsIn(e, r.toks[e].match)
			e = r.toks[e].match + 1
		case r.is(e, "::") && r.is(e+1, "<") && r.afterTypes(e+1) > e+1:
			e = r.afterTypes(e + 1)
		case r.is(e, "."):
			if r.kind(e+1) != 'i' {
				return -1, e, b, false
			}
			name := r.text(e + 1)
			open := e + 2
			if r.is(open, "::") {
				open = r.afterTypes(open + 1)
			}
			if name == "await" || !r.is(open, "(") {
				e += 2
				continue
			}
			end := r.toks[open].match
			if len(r.fns[name]) > 0 || r.traits && r.writes && b&cargoConfig != 0 {
				return -1, e, b, false
			}
			if rustCallMethods[name] && !r.callsWith(open, b) {
				return -1, e, b, false
			}
			if rustAddMethods[name] || rustAskMethods[name] {
				return r.asked(name, s, e, b)
			}
			if !rustPassMethods[name] {
				return -1, e, b, false
			}
			b = whole(b | r.bitsIn(open, end))
			e = end + 1
		case r.is(e, "+"):
			end := r.segment(e)
			b = whole(b | r.bitsIn(e, end))
			e = end
		case r.is(e, "as"):
			e = r.segment(e)
		case r.is(e, "=="), r.is(e, "!="), r.is(e, "<"), r.is(e, ">"), r.is(e, "<="), r.is(e, ">="):
			return r.asked("eq", s, e, b)
		default:
			return s, e, b, false
		}
	}
	return -1, e, b, false
}

// asked ends the way of a value that a question is asked about. In a script that writes files, a compared
// value is not followed further and counts as written.
func (r *rustReader) asked(name string, s, e int, b byte) (int, int, byte, bool) {
	if r.writes && rustCompares[name] {
		return -1, e, b, false
	}
	return s, e, b, true
}

// callsWith gives a value to the closure or the function in the brackets at open.
func (r *rustReader) callsWith(open int, b byte) bool {
	i, end := open+1, r.toks[open].match
	if r.is(i, "move") {
		i++
	}
	if r.is(i, "|") {
		r.holdAll(r.toks[i].fn, i+1, r.toks[i].match, b)
		return true
	}
	first := i
	for i < end && (r.kind(i) == 'i' || r.is(i, "::")) {
		r.left--
		i++
	}
	if i != end || i == first {
		return false
	}
	return r.call(first, end-1, 0, b) != 0
}

// call gives a value to parameter n of the function that is named by the tokens first to last. It
// returns 0 when the function is not known, 1 when it only reads, and 2 when it hands the value on.
func (r *rustReader) call(first, last, n int, b byte) int {
	name := r.text(last)
	if first == last && !r.other[name] && !r.vars[name] && len(r.fns[name]) > 0 && !r.std[name] {
		for _, f := range r.fns[name] {
			if r.left -= 8; r.left <= 0 || !f.body || !f.plain || n >= len(f.params) || f.params[n] == "" {
				return 0
			}
			for _, p := range strings.Fields(f.params[n]) {
				r.hold(f.scope, p, b)
			}
		}
		return 1
	}
	full := name
	if last > first {
		full = r.text(last-2) + "::" + name
		if q := r.text(last - 2); r.other[q] || last-first > 2 && (!rustStdNames[r.text(first)] || r.other[r.text(first)]) {
			return 0
		}
	} else if r.other[name] || r.vars[name] || len(r.fns[name]) > 0 {
		return 0
	} else if r.std[name] {
		for _, m := range []string{"fs::", "env::", "iter::"} {
			if rustReadFns[m+name] || rustPassFns[m+name] || name == "copy" {
				full = m + name
				break
			}
		}
	}
	switch {
	case rustReadFns[full], full == "fs::copy" && n == 0:
		return 1
	case rustPassFns[full]:
		return 2
	}
	return 0
}

// around reads what the value in tokens s to e is part of: an argument, a list, a block, an assignment.
func (r *rustReader) around(s, e int, b byte) (int, int, byte, bool) {
	const lost = -1
	p, l, fn := r.toks[s].parent, s-1, r.toks[s].fn
	if p >= 0 && r.is(p-1, "!") && r.kind(p-2) == 'i' {
		return r.inMacro(s, e, p, b)
	}
	end := r.is(e, ",") || r.is(e, ";") || r.kind(e) == 'c' || e >= len(r.toks)
	switch {
	case r.is(l, "&"), r.is(l, "*"), r.is(l, "ref"):
		return l, e, b, false
	case r.is(l, "mut"):
		return lost, e, b, false // a reference that can be written through
	case r.is(l, "=="), r.is(l, "!="):
		return r.asked("eq", s, e, b)
	case r.is(l, "+"):
		for s = l; s-1 > p && !r.is(s-1, ",") && !r.is(s-1, ";") && !r.is(s-1, "=") && !r.is(s-1, "=>") && !r.is(s-1, "return") && !r.is(s-1, "}") && r.text(s-1) != "|"; s-- {
			if r.left--; r.kind(s-1) == 'c' {
				s = r.toks[s-1].match + 1
			}
		}
		return s, e, whole(b | r.bitsIn(s, l)), false
	case r.is(l, "="), r.is(l, "+="):
		if !end && !r.is(e, "{") && !r.is(e, "else") && !r.is(e, "&&") {
			return lost, e, b, false
		}
		if !r.assign(l, p, fn, b) {
			return lost, e, b, false
		}
		return s, e, b, true
	case r.is(l, "return"):
		if !r.returned(p, b) {
			return lost, e, b, false
		}
		return s, e, b, true
	case r.is(l, "in") && r.is(e, "{"):
		for l--; l > p && !r.is(l, "for"); l-- {
			if r.left--; r.ident(l) && !r.is(l+1, "::") && !r.is(l+1, "(") {
				r.hold(fn, r.toks[l].text, b)
			}
		}
		return s, e, b, true
	case r.is(l, "||"):
		return l, e, b, false
	case r.kind(l) == 'c' && r.is(l, "|"):
		if l = r.toks[l].match; r.is(l-1, "move") {
			l--
		}
		return l, e, b, false
	case p < 0:
		return lost, e, b, false
	case r.is(p, "("):
		if l != p && !r.is(l, ",") || !end {
			return lost, e, b, false
		}
		return r.argument(s, e, p, b)
	case r.is(p, "["):
		if l != p && !r.is(l, ",") || !end {
			return lost, e, b, false
		}
		if r.is(p-1, "#") || r.is(p-1, "!") && r.is(p-2, "#") {
			return s, e, b, true // an attribute
		}
		if r.ident(p-1) || r.kind(p-1) == 'c' && !r.is(p-1, "|") && !r.is(p-1, "}") {
			return lost, e, b, false // an index
		}
		return p, r.toks[p].match + 1, b, false
	case !r.is(p, "{"):
		return lost, e, b, false
	}
	if l != p && !r.is(l, ";") && !r.is(l, "}") {
		return lost, e, b, false
	}
	if r.is(e, ";") {
		return s, e, b, true
	}
	if !r.is(e, "}") {
		return lost, e, b, false
	}
	return r.blockValue(p, b)
}

// blockValue follows the value of a function or of a closure whose body is the block at open.
func (r *rustReader) blockValue(open int, b byte) (int, int, byte, bool) {
	e := r.toks[open].match + 1
	f := r.bodies[open]
	if f == 0 {
		if r.is(open-1, "|") || r.is(open-1, "||") || r.is(open-1, "unsafe") {
			return open, e, b, false
		}
		return -1, e, b, false
	}
	r.result(f, b)
	if o := r.toks[open].parent; o >= 0 { // a trait can call it without its name
		for i := o - 1; i >= 0 && r.toks[i].parent == r.toks[o].parent && !r.is(i, ";") && !r.is(i, "}"); i-- {
			if r.left--; r.is(i, "for") {
				return -1, e, b, false
			}
		}
	}
	return open, e, b, true
}

// returned records a value that leaves the function around the bracket at p. In a closure it does not.
func (r *rustReader) returned(p int, b byte) bool {
	for ; p >= 0; p = r.toks[p].parent {
		r.left--
		if f := r.bodies[p]; f != 0 {
			r.result(f, b)
			return true
		}
		if t := r.text(p - 1); t == "|" || t == "||" {
			break
		}
	}
	return false
}

// result records what a function returns, for its calls and for its name as a value.
func (r *rustReader) result(f int, b byte) {
	r.hold(0, r.names[f]+"()", b)
	r.hold(0, r.names[f], b)
}

// commas counts the commas between the bracket at p and the token s inside it.
func (r *rustReader) commas(p, s int) (n int) {
	for i := p + 1; i < s; i++ {
		if r.left--; r.toks[i].kind == 'o' {
			i = r.toks[i].match
		} else if r.is(i, ",") {
			n++
		}
	}
	return n
}

// inMacro follows a value among the arguments of the macro whose bracket is at p.
func (r *rustReader) inMacro(s, e, p int, b byte) (int, int, byte, bool) {
	name, end := r.text(p-2), r.toks[p].match+1
	switch {
	case r.macros[name], r.globs && r.writes:
		return -1, e, b, false
	case rustPrintMacros[name]:
		if strings.Contains(name, "assert") && r.commas(p, s) > 1 {
			return s, e, b, true // the message
		}
		return r.asked(name, s, e, b)
	case rustPassMacros[name]:
		return r.pathStart(p - 2), end, whole(b | r.bitsIn(p, end)), false
	}
	return -1, e, b, false
}

// assign gives a value to what stands before the = at eq. It reports false when that is not known.
func (r *rustReader) assign(eq, p, fn int, b byte) bool {
	i := eq - 1
	for ; i > p && !r.is(i, ";") && !r.is(i, "}") && !r.is(i, "=>"); i-- {
		if r.left--; r.is(i, "$") {
			return false // a name that a macro is given
		}
		if r.kind(i) == 'c' {
			i = r.toks[i].match
			continue
		}
		if r.is(i, "let") {
			end := i + 1
			for end < eq && !r.is(end, ":") {
				if r.left--; r.kind(end) == 'o' {
					end = r.toks[end].match
				}
				end++
			}
			r.holdAll(fn, i+1, end, b)
			return true
		}
		if (r.is(i, "const") || r.is(i, "static")) && !r.is(i-1, "'") {
			if i++; r.is(i, "mut") {
				i++
			}
			r.hold(fn, r.text(i), b)
			r.hold(0, r.text(i), b)
			return r.ident(i)
		}
	}
	return r.is(p, "{") && i+2 == eq && r.put(i+1, fn, b)
}

// put adds a value to the variable at i. A reference to another one is not followed.
func (r *rustReader) put(i, fn int, b byte) bool {
	if !r.owned[rustName{fn, r.text(i)}] {
		return false
	}
	r.hold(fn, r.text(i), b)
	return true
}

// argument follows a value that is an argument in the brackets at p, or part of a tuple.
func (r *rustReader) argument(s, e, p int, b byte) (int, int, byte, bool) {
	const lost = -1
	end, last := r.toks[p].match+1, p-1
	if r.is(last, ">") {
		for last--; last > p-60 && !r.is(last, "::") && r.kind(last) != 0; last-- {
			r.left--
		}
		last--
	}
	if !r.ident(last) {
		if r.kind(last) == 'c' && !r.is(last, "|") && !r.is(last, "}") {
			return lost, e, b, false // a call of what a call returned
		}
		return p, end, b, false
	}
	n := 0
	for i := p + 1; i < s; i++ {
		if r.left--; r.toks[i].kind == 'o' {
			i = r.toks[i].match
		} else if r.is(i, ",") {
			n++
		} else if r.is(i, "<") {
			return lost, e, b, false
		}
	}
	if !r.is(last-1, ".") {
		first := r.pathStart(last)
		if r.is(first-1, "::") || r.is(first-1, ">") || r.is(first-1, "$") {
			return lost, e, b, false
		}
		switch r.call(first, last, n, b) {
		case 1:
			return s, e, b, true
		case 2:
			return first, end, whole(b | r.bitsIn(p, end)), false
		}
		return lost, e, b, false
	}
	name, recv := r.text(last), r.chainStart(last)
	if recv < 0 {
		return lost, e, b, false
	}
	switch {
	case len(r.fns[name]) > 0:
		return lost, e, b, false
	case (name == "ok_or" || name == "ok_or_else" || name == "map_err") && r.is(end, "?") && r.returned(r.toks[p].parent, b):
		return s, e, b, true // the error leaves the function
	case rustAskArgs[name]:
		return r.asked(name, s, e, b)
	case rustAddMethods[name]:
		done := recv == last-2 && r.put(recv, r.toks[s].fn, b)
		if !done {
			s = lost
		}
		return s, e, b, done
	case rustPassMethods[name]:
		return recv, end, whole(b | r.bitsIn(recv, end)), false
	case name == "open" && r.opensToRead(recv, last-1):
		return s, e, b, true
	}
	return lost, e, b, false
}

// opensToRead reports whether the tokens are OpenOptions::new() or File::options() with read(true) only.
func (r *rustReader) opensToRead(from, end int) bool {
	var b strings.Builder
	for i := from; i < min(end, from+40); i++ {
		b.WriteString(r.toks[i].text)
	}
	return !r.other["OpenOptions"] && !r.other["File"] && rustReadOnlyRE.MatchString(b.String())
}

// skipRustLiteral returns the index after the string or character literal that starts at s[i], or i when
// none does. A lifetime ('a) is no literal.
func skipRustLiteral(s string, i int) int {
	switch s[i] {
	case '"':
		for j := i + 1; j < len(s); j++ {
			if s[j] == '\\' {
				j++
			} else if s[j] == '"' {
				return j + 1
			}
		}
		return len(s)
	case 'r':
		if i > 0 && isWordChar(s[i-1]) && s[i-1] != 'b' && s[i-1] != 'c' {
			return i
		}
		j := i + 1
		for j < len(s) && s[j] == '#' {
			j++
		}
		if j >= len(s) || s[j] != '"' {
			return i
		}
		end := strings.Index(s[j+1:], `"`+s[i+1:j])
		if end < 0 {
			return len(s)
		}
		return j + 1 + end + (j - i)
	case '\'':
		if i+1 >= len(s) {
			return i
		}
		if s[i+1] == '\\' {
			if n := strings.IndexByte(s[min(len(s), i+3):min(len(s), i+14)], '\''); n >= 0 {
				return i + 3 + n + 1
			}
			return i
		}
		_, n := utf8.DecodeRuneInString(s[i+1:])
		if i+1+n < len(s) && s[i+1+n] == '\'' {
			return i + n + 2
		}
	}
	return i
}
