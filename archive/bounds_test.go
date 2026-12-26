package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Planning stays within the time of a Read, whatever the shape of the source.
func TestPlanningTime(t *testing.T) {
	const size = 128 << 10
	fill := func(unit string) string { return strings.Repeat(unit, size/len(unit)) }
	setup := func(body string) []tf { return []tf{{name: "p-1/setup.py", body: body}} }
	backends := []tf{{name: "p-1/pyproject.toml", body: "[build-system]\nbackend-path = [" + fill("'b',") + "]"}}
	for i := range 2000 {
		backends = append(backends, tf{name: "p-1/m/" + strings.Repeat("x", i%50+1) + ".py"})
	}
	for name, files := range map[string][]tf{
		"open lists":             setup(fill("from x import  (\n")),
		"open lists on one line": setup(fill("from x import  (;")),
		"long module":            setup("import " + fill("a.") + "a"),
		"long from":              setup("from " + fill("a.") + "a import " + fill("b,")),
		"many imports":           setup(fill("import a.b.c\n")),
		"many names":             setup("from a import (" + fill("b,") + ")"),
		"quotes":                 setup(fill("'")),
		"many backends":          backends,
	} {
		data := tgz(t, "", files...)
		start := time.Now()
		read(t, data, Options{Registry: PyPI})
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s: %s", name, d)
		}
	}
}

// A command that changes folder without end stays within the time of a Read.
func TestCommandPlanningTime(t *testing.T) {
	long := strings.Repeat("cd a ", 512<<10/5)
	manifest := func(cmd string) string { return `{"scripts":{"install":"` + cmd + `"}}` }
	for name, files := range map[string][]tf{
		"hook":           {{name: "package/package.json", body: manifest(long)}},
		"shell":          {{name: "package/package.json", body: manifest("sh go.sh")}, {name: "package/go.sh", body: long}},
		"gyp":            {{name: "package/binding.gyp", body: `{"x":"<!(` + long + `)"}`}},
		"back and forth": {{name: "package/package.json", body: manifest(strings.Repeat("cd a; cd ..; ", 40_000))}},
		"one name many times": {
			{name: "package/package.json", body: manifest(strings.Repeat("node x ", 40_000))},
			{name: "package/x"}, {name: "package/x"}, {name: "package/x"},
		},
	} {
		data := tgz(t, "", files...)
		start := time.Now()
		read(t, data, Options{Registry: NPM})
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s: %s", name, d)
		}
	}
}

// Every folder a command changes to is followed, or the record says that one was not.
func TestCommandFolders(t *testing.T) {
	var many strings.Builder
	for i := range 9 {
		fmt.Fprintf(&many, "cd d%d && ", i)
	}
	for name, tc := range map[string]struct {
		cmd      string
		complete bool
	}{
		"in a -c string":       {`sh -c "cd lib && node x.dat"`, true},
		"in a -c string, semi": {`bash -c 'cd lib; node x.dat'`, true},
		"after an option":      {`cd -- lib && node x.dat`, true},
		"too many changes":     {many.String() + "cd ../lib && node x.dat", false},
	} {
		manifest, err := json.Marshal(map[string]any{"scripts": map[string]string{"install": tc.cmd}})
		if err != nil {
			t.Fatal(err)
		}
		p := read(t, tgz(t, "",
			tf{name: "package/package.json", body: string(manifest)},
			tf{name: "package/lib/x.dat", body: "run-marker()"},
		), Options{Registry: NPM})
		if p.Coverage.Complete != tc.complete {
			t.Errorf("%s: coverage %+v", name, p.Coverage)
		}
		if tc.complete && !strings.Contains(p.InstallText(), "run-marker()") {
			t.Errorf("%s: groups %v", name, groups(p))
		}
	}
}

// Of several manifests in the root, one that leaves the build in is enough.
func TestImplicitGypInstallWithTwoManifests(t *testing.T) {
	p := read(t, tgz(t, "",
		tf{name: "x/package.json", body: `{"gypfile":false}`},
		tf{name: "package/package.json", body: `{}`},
		tf{name: "package/binding.gyp", body: `{}`},
	), Options{Registry: NPM})
	if !strings.Contains(p.InstallText(), "install: node-gyp rebuild") {
		t.Errorf("install %q", p.InstallText())
	}
}

func TestPlanningStopsAtTheTimeLimit(t *testing.T) {
	data := tgz(t, "", tf{name: "p-1/setup.py", body: strings.Repeat("import a.b.c.d\n", 200_000)})
	start := time.Now()
	p := read(t, data, Options{Registry: PyPI, Limits: Limits{MaxDuration: 20 * time.Millisecond}})
	if d := time.Since(start); d > 20*time.Second || p.Coverage.Complete || p.Coverage.Reasons[ReasonOverSizeLimit] == 0 {
		t.Errorf("after %s: %+v", d, p.Coverage)
	}
}

func TestNPMNamesAsUnpacked(t *testing.T) {
	for _, prefix := range []string{"./", "package/", "/package/"} {
		p := read(t, tgz(t, "",
			tf{name: prefix + "package.json", body: `{"scripts":{"install":"node hook.dat"}}`},
			tf{name: prefix + "hook.dat", body: "run()"},
		), Options{Registry: NPM})
		if len(p.Hooks) != 1 || !strings.Contains(p.InstallText(), "run()") || !p.Coverage.Complete {
			t.Errorf("%q: hooks %v groups %v coverage %+v", prefix, p.Hooks, groups(p), p.Coverage)
		}
	}
	p := read(t, tgz(t, "",
		tf{name: "./package.json", body: `{"scripts":{"install":"node lib/hook.dat"}}`},
		tf{name: "./lib/hook.dat", body: "run()"},
	), Options{Registry: NPM})
	if !strings.Contains(p.InstallText(), "run()") {
		t.Errorf("groups %v", groups(p))
	}
}

func TestPyPILayouts(t *testing.T) {
	setup := tf{name: "p-1/setup.py", body: "import helper"}
	flat := []tf{{name: "setup.py", body: "import helper"}, {name: "helper.py"}, {name: "pkg/__init__.py"}}
	extra := []tf{{name: "p-1/PKG-INFO", body: "Name: p"}, setup, {name: "p-1/helper.py"}, {name: "x.dist-info/WHEEL"}}
	bare := []tf{setup, {name: "p-1/helper.py"}, {name: "x.dist-info/METADATA"}}
	for name, data := range map[string][]byte{
		"flat tar": tgz(t, "", flat...), "flat zip": zipped(t, flat...),
		"zip with a dist-info folder": zipped(t, extra...), "no PKG-INFO": zipped(t, bare...),
	} {
		p := read(t, data, Options{Registry: PyPI})
		run := 0
		for _, g := range groups(p) {
			if g == GroupRun {
				run++
			}
		}
		if p.InstallText() != "import helper\n" || run != 2 {
			t.Errorf("%s: install %q groups %v", name, p.InstallText(), groups(p))
		}
	}
}

// A file that code names is read whatever its ending, and counts as one that can run.
func TestNamedFilesOfAnyEnding(t *testing.T) {
	for name, tc := range map[string]struct {
		reg   Registry
		files []tf
		want  []string
	}{
		"main requires": {NPM, []tf{
			{name: "package/package.json", body: `{"main":"m.js"}`},
			{name: "package/m.js", body: "// it's here\nrequire('./p.txt')"},
			{name: "package/p.txt", body: "require('./q.cfg')"},
			{name: "package/q.cfg", body: "1"},
		}, []string{"package/p.txt", "package/q.cfg"}},
		"a later file reads": {NPM, []tf{
			{name: "package/lib/deep.js", body: "fs.readFileSync(path.join(__dirname, 'p.dat'))"},
			{name: "package/lib/p.dat", body: "1"},
		}, []string{"package/lib/p.dat"}},
		"hook reads": {NPM, []tf{
			{name: "package/package.json", body: `{"scripts":{"install":"node h.js"}}`},
			{name: "package/h.js", body: "eval(fs.readFileSync(path.join(__dirname,'p.dat'))+'')"},
			{name: "package/p.dat", body: "1"},
		}, []string{"package/p.dat"}},
		"setup.py opens": {PyPI, []tf{
			{name: "p-1/setup.py", body: "exec(open('p.txt').read())"},
			{name: "p-1/p.txt", body: "1"},
		}, []string{"p-1/p.txt"}},
		"module opens": {PyPI, []tf{
			{name: "p-1/pkg/__init__.py", body: "exec(open(here + '/p.bin').read())"},
			{name: "p-1/pkg/p.bin", body: "1"},
		}, []string{"p-1/pkg/p.bin"}},
	} {
		p := read(t, tgz(t, "", tc.files...), Options{Registry: tc.reg})
		got := groups(p)
		for _, w := range tc.want {
			if g := got[w]; g != GroupRun && g != GroupImport {
				t.Errorf("%s: %s in group %d of %v", name, w, g, got)
			}
		}
		if !p.Coverage.Complete || p.Coverage.CanRun != p.Coverage.CanRunRead {
			t.Errorf("%s: %+v", name, p.Coverage)
		}
	}
}

func TestNamedFileWithoutRoom(t *testing.T) {
	p := read(t, tgz(t, "",
		tf{name: "package/lib/a.js", body: "read('./p.dat')"},
		tf{name: "package/lib/p.dat", body: strings.Repeat("1", 100)},
	), Options{Registry: NPM, Limits: Limits{ImportBytes: 10}})
	if p.Coverage.Complete || !hasGap(p.Coverage, "package/lib/p.dat", ReasonCut) {
		t.Errorf("coverage %+v", p.Coverage)
	}
}

func TestDocumentGivenToInterpreter(t *testing.T) {
	for cmd, want := range map[string]bool{
		"node NOTES.md": true, "cat NOTES.md | sh": true, "./NOTES.md": true,
		"echo see NOTES.md": false, "node a.js && echo NOTES.md": false,
	} {
		p := read(t, tgz(t, "",
			tf{name: "package/package.json", body: `{"scripts":{"install":"` + cmd + `"}}`},
			tf{name: "package/NOTES.md", body: "body-of-the-notes"},
			tf{name: "package/a.js"},
		), Options{Registry: NPM})
		if got := strings.Contains(p.InstallText(), "body-of-the-notes"); got != want {
			t.Errorf("%q: %v", cmd, got)
		}
	}
}

func gzipped(t *testing.T, raw []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	gw := gzip.NewWriter(&out)
	_, _ = gw.Write(raw)
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// A regular entry whose name ends "/" and that holds content. The writer refuses to make one,
// so the name is changed in the finished header block.
func TestFolderEntryWithContent(t *testing.T) {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "package/dX", Mode: 0o644, Size: 4, Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("text"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	b := raw.Bytes()
	b[len("package/d")] = '/'
	copy(b[148:156], "        ")
	sum := 0
	for _, c := range b[:512] {
		sum += int(c)
	}
	for j := 153; j >= 148; j-- {
		b[j] = byte('0' + sum&7)
		sum >>= 3
	}
	b[154], b[155] = 0, ' '
	p := read(t, gzipped(t, b), Options{Registry: NPM})
	if p.Coverage.Complete || p.Coverage.Reasons[ReasonArchiveError] == 0 {
		t.Errorf("coverage %+v", p.Coverage)
	}
}

func TestGlobalHeaders(t *testing.T) {
	for key, complete := range map[string]bool{"comment": true, "path": false} {
		var raw bytes.Buffer
		tw := tar.NewWriter(&raw)
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "g", PAXRecords: map[string]string{key: "v"}}); err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "p-1/a.py", Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		p := read(t, gzipped(t, raw.Bytes()), Options{Registry: PyPI})
		if p.Coverage.GlobalHeaders != 1 || p.Coverage.Complete != complete {
			t.Errorf("%s: %+v", key, p.Coverage)
		}
	}
}

// Every way a hook command names a file gets that file read, as install code.
func TestHookCommandNames(t *testing.T) {
	for name, tc := range map[string]struct{ cmd, file string }{
		"quoted space":      {`node "a b.dat"`, "a b.dat"},
		"single quotes":     {`node 'a b.dat'`, "a b.dat"},
		"escaped space":     {`node a\ b.dat`, "a b.dat"},
		"quote in a quote":  {`sh -c "node 'a b.dat'"`, "a b.dat"},
		"after cd":          {`cd lib && node x.dat`, "lib/x.dat"},
		"after cd, no ext":  {`cd lib && node run`, "lib/run.js"},
		"cd twice":          {`cd lib; cd sub && node x.dat`, "lib/sub/x.dat"},
		"cd with a space":   {`cd "my lib" && node x.dat`, "my lib/x.dat"},
		"root after cd":     {`cd lib && node ../x.dat`, "x.dat"},
		"script in a shell": {`sh go.sh`, "lib/x.dat"},
	} {
		manifest, err := json.Marshal(map[string]any{"scripts": map[string]string{"postinstall": tc.cmd}})
		if err != nil {
			t.Fatal(err)
		}
		p := read(t, tgz(t, "",
			tf{name: "package/package.json", body: string(manifest)},
			tf{name: "package/go.sh", body: "cd lib\nnode x.dat\n"},
			tf{name: "package/" + tc.file, body: "run-marker()"},
		), Options{Registry: NPM})
		if groups(p)["package/"+tc.file] != GroupRun || !strings.Contains(p.InstallText(), "run-marker()") || !p.Coverage.Complete {
			t.Errorf("%s: groups %v coverage %+v", name, groups(p), p.Coverage)
		}
	}
}

func TestImplicitGypInstall(t *testing.T) {
	const hook = "install: node-gyp rebuild"
	for name, tc := range map[string]struct {
		manifest string
		scripts  map[string]string
		gyp      string
		want     bool
	}{
		"no script":        {`{}`, nil, "binding.gyp", true},
		"postinstall only": {`{"scripts":{"postinstall":"node a.js"}}`, nil, "binding.gyp", true},
		"own install":      {`{"scripts":{"install":"node a.js"}}`, nil, "binding.gyp", false},
		"own preinstall":   {`{}`, map[string]string{"preinstall": "node a.js"}, "binding.gyp", true},
		"turned off":       {`{"gypfile":false}`, nil, "binding.gyp", false},
		"not in the root":  {`{}`, nil, "sub/binding.gyp", false},
	} {
		p := read(t, tgz(t, "",
			tf{name: "package/package.json", body: tc.manifest},
			tf{name: "package/" + tc.gyp, body: `{"targets":[{"sources":["src/a.cc"],"x":"<!(node gen.dat)"}]}`},
			tf{name: "package/src/a.cc", body: "int compiled_marker;"},
			tf{name: "package/gen.dat", body: "generator-marker()"},
		), Options{Registry: NPM, Scripts: tc.scripts})
		install := p.InstallText()
		if strings.Contains(install, hook) != tc.want {
			t.Errorf("%s: %q", name, install)
		}
		if tc.want && (!strings.Contains(install, "generator-marker()") || strings.Contains(install, "compiled_marker")) {
			t.Errorf("%s: %q", name, install)
		}
	}
}
