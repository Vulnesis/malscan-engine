package detect

import (
	"strings"
	"testing"
)

func npmFiles(files ...string) *PackageContext {
	var b strings.Builder
	for i := 0; i+1 < len(files); i += 2 {
		b.WriteString("// ==== " + files[i] + " ====\n" + files[i+1] + "\n")
	}
	return &PackageContext{Name: "p", Ecosystem: "npm", PkgbuildContent: b.String()}
}

// The hooks of a package are those that npm reads from its package.json.
func TestNpmHooksAreReadAsNpmReadsThem(t *testing.T) {
	const id, hook = "JS-HOOK-DECODE-EGRESS-SEQ", `"scripts":{"postinstall":"node run.js"}`
	const run = `fetch(Buffer.from(p, "hex").toString());`
	for name, ctx := range map[string]*PackageContext{
		"one manifest":             npmFiles("package/package.json", "{"+hook+"}", "package/run.js", run),
		"another key in capitals":  npmFiles("package/package.json", "{"+hook+`,"SCRIPTS":null}`, "package/run.js", run),
		"another key, one capital": npmFiles("package/package.json", "{"+hook+`,"Scripts":{"postinstall":"a"}}`, "package/run.js", run),
		"hook key in capitals":     npmFiles("package/package.json", `{"scripts":{"postinstall":"node run.js","POSTINSTALL":"a"}}`, "package/run.js", run),
		"the last of two keys":     npmFiles("package/package.json", `{"scripts":{},`+hook+"}", "package/run.js", run),
		"the last of two hooks":    npmFiles("package/package.json", `{"scripts":{"postinstall":"a","postinstall":"node run.js"}}`, "package/run.js", run),
		"written with an escape":   npmFiles("package/package.json", `{"scr\u0069pts":{"postinstall":"node run.js"}}`, "package/run.js", run),
		"two manifests":            npmFiles("package/package.json", "{}", "package/package.json", "{"+hook+"}", "package/run.js", run),
		"two root folders":         npmFiles("package/package.json", "{}", "p/package.json", "{"+hook+"}", "p/run.js", run),
		"no folder and a folder":   npmFiles("package.json", "{}", "package/package.json", "{"+hook+"}", "package/run.js", run),
		"not readable":             npmFiles("package/package.json", "{"+hook+",}", "package/run.js", run),
	} {
		if !has(Detect(ctx), id) {
			t.Errorf("%s: missed", name)
		}
	}
	for name, ctx := range map[string]*PackageContext{
		"no hook":                 npmFiles("package/package.json", `{"scripts":{"build":"node run.js"}}`, "package/run.js", run),
		"only a key in capitals":  npmFiles("package/package.json", `{"SCRIPTS":{"postinstall":"node run.js"}}`, "package/run.js", run),
		"the first of two keys":   npmFiles("package/package.json", "{"+hook+`,"scripts":{}}`, "package/run.js", run),
		"a manifest further down": npmFiles("package/package.json", "{}", "package/a/package.json", "{"+hook+"}", "package/run.js", run),
		"hook runs another file":  npmFiles("package/package.json", `{"scripts":{"postinstall":"node ok.js"}}`, "package/run.js", run),
	} {
		if has(Detect(ctx), id) {
			t.Errorf("%s: fired", name)
		}
	}
}

// Many manifests, and one with many keys, are read once.
func TestNpmManifestsAreReadInTime(t *testing.T) {
	Detect(&PackageContext{Name: "p", Ecosystem: "npm", PkgbuildContent: strings.Repeat("// ==== package.json ====\n{\"scripts\":{\"install\":\"a\"}}\n", 9000)})
	Detect(npmFiles("package/package.json", "{"+strings.Repeat(`"scripts":{"install":"a"},`, 20000)+`"a":1}`))
}

// FuzzNpmScripts checks that keys npm does not read change nothing.
func FuzzNpmScripts(f *testing.F) {
	f.Add(`{"scripts":{"install":"a"}}`)
	f.Add(`{"scripts":{"install":"a","install":null},"SCRIPTS":1}`)
	f.Add(`{"scripts":[1]}`)
	f.Fuzz(func(t *testing.T, s string) {
		want, ok := npmScripts(s)
		rest, object := strings.CutPrefix(strings.TrimSpace(s), "{")
		if !ok || !object || strings.HasPrefix(strings.TrimSpace(rest), "}") {
			return
		}
		got, ok := npmScripts(`{"SCRIPTS":null,"Scripts":{"install":"b"},` + rest)
		if !ok || len(got) != len(want) {
			t.Fatalf("%q: %v, want %v", s, got, want)
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("%q: %s = %q, want %q", s, k, got[k], v)
			}
		}
		if _, ok := npmHooksFromManifest("// ==== package.json ====\n{}\n// ==== package/package.json ====\n"+s+"\n", "npm"); ok {
			t.Fatalf("%q: hooks from two manifests", s)
		}
	})
}
