package detect

import (
	"path"
	"regexp"
	"strings"
)

// An npm lifecycle hook is usually one command, `node install.js`, and the code that runs at
// install time is the file it names. The npm processor passes the hook command lines as
// InstallScriptContent and the tarball's files as PkgbuildContent, so without this the engine
// judged the hook file as library content: hook_only rules were demoted in the one file that
// auto-executes. metrics-probe-9b4c 1.0.0 (GCVE-110-NPM-2026-033137, missed by the scanner and
// confirmed in the 2026-10-25 audit) is `preinstall: node run.js`, where run.js bypasses UAC and
// uploads Windows credentials.
var npmHookNodeRe = regexp.MustCompile(`\bnode(?:\.exe)?[ \t]+(?:-[-\w]+(?:=\S+)?[ \t]+)*["']?((?:\./)?[\w@./-]+\.[cm]?js)\b`)

// npmHookNamedRe and npmHookBareRe are other ways a hook names a file, for the review rules.
var (
	npmHookNamedRe = regexp.MustCompile(npmHookRunner + `((?:\./)?[\w@./-]+\.[cm]?[jt]s)\b`)
	npmHookBareRe  = regexp.MustCompile(npmHookRunner + `((?:\./)?[\w@./-]*\w|\.)/?(?:["'\s;&|)]|$)`)
)

const npmHookRunner = `\b(?:node(?:\.exe)?|bun(?:[ \t]+run)?|tsx|ts-node)[ \t]+(?:-[-\w]+(?:=\S+)?[ \t]+)*["']?`

// npmHookEndings are the files that a name without an ending can stand for.
var npmHookEndings = []string{"", ".js", ".cjs", ".mjs", ".ts", "/index.js"}

// npmHookImportRe is a local module an inline hook loads: `node -e "import('./src/agent.js').then(…)"`,
// `node -e "require('./lib/setup')"`. iobend 2.6.4 (GCVE-110-NPM-2026-033894, kept as malware in the
// 2026-10-25 audit) installs a login-persistent agent daemon this way, from src/services/agentDaemon.js.
var npmHookImportRe = regexp.MustCompile("\\b(?:import|require)\\(\\s*\\\\?[\"'`]((?:\\.{1,2}/)[\\w@./-]+?)(?:\\.([cm]?js))?\\\\?[\"'`]")

// npmFileLoadRe is a file of the package that another one loads: require('./a'), import './a.js', from '../a'.
var npmFileLoadRe = regexp.MustCompile("(?:\\b(?:import|require)\\s*\\(\\s*|\\bfrom\\s*|\\bimport\\s*)[\"'`](\\.{1,2}/[\\w@./-]+)[\"'`]")

// npmHookMaxLoaded is how many of them are read for one package.
const npmHookMaxLoaded = 20

var (
	npmScriptKeyRe  = regexp.MustCompile(`^[\w:-]+$`)
	npmInstallHooks = map[string]bool{"preinstall": true, "install": true, "postinstall": true}
)

// npmHookFiles returns the bodies of the package files that npm lifecycle hooks run with node,
// joined, or "" when there are none (or the content carries no file markers to find them by).
func npmHookFiles(ctx *PackageContext) string {
	files, _ := npmHookFileList(ctx)
	return strings.Join(files, "")
}

// npmHookFileList returns the same bodies one by one, each with a line break at its end, and apart from
// them more files for the rules in hook_downloads.go.
func npmHookFileList(ctx *PackageContext) (files, more []string) {
	if !strings.EqualFold(strings.TrimSpace(ctx.Ecosystem), "npm") || ctx.InstallScriptContent == "" {
		return nil, nil
	}
	fi := newFileIndex(ctx.PkgbuildContent, ctx.Ecosystem)
	if fi == nil {
		return nil, nil
	}
	want := map[string]bool{}
	// Only the install hooks run when a consumer installs from the registry; prepare and
	// prepublish run in the package's own checkout.
	install := npmInstallLines(ctx.InstallScriptContent)
	for _, m := range npmHookNodeRe.FindAllStringSubmatch(install, -1) {
		want[path.Clean(m[1])] = true
	}
	for _, m := range npmHookImportRe.FindAllStringSubmatch(install, -1) {
		if m[2] != "" {
			want[path.Clean(m[1]+"."+m[2])] = true
			continue
		}
		for _, ext := range []string{".js", ".cjs", ".mjs", "/index.js"} {
			want[path.Clean(m[1]+ext)] = true
		}
	}
	also := map[string]bool{}
	for _, m := range npmHookNamedRe.FindAllStringSubmatch(install, -1) {
		also[path.Clean(m[1])] = true
	}
	for _, m := range npmHookBareRe.FindAllStringSubmatch(install, -1) {
		for _, ext := range npmHookEndings {
			also[path.Clean(m[1]+ext)] = true
		}
	}
	if len(want)+len(also) == 0 {
		return nil, nil
	}
	lines := strings.Split(ctx.PkgbuildContent, "\n")
	byPath := map[string]string{}
	var paths, morePaths, texts []string
	for _, s := range fi.segs {
		// Tarball entries are "package/<path>"; a hook names the path relative to the package root.
		rel := strings.ReplaceAll(s.path, `\`, "/")
		if i := strings.IndexByte(rel, '/'); i >= 0 {
			rel = rel[i+1:]
		}
		rel = path.Clean(rel)
		body := strings.Join(lines[s.start:s.end], "\n") + "\n"
		if want[rel] {
			files, paths = append(files, body), append(paths, rel)
		} else if also[rel] {
			more, morePaths = append(more, body), append(morePaths, rel)
		} else if _, twice := byPath[rel]; !twice {
			byPath[rel] = body
		}
	}
	// What these files load is read for the same rules.
	paths = append(paths, morePaths...)
	texts = append(append(texts, files...), more...)
	for i, loaded := 0, 0; i < len(paths) && loaded < npmHookMaxLoaded; i++ {
		for _, m := range npmFileLoadRe.FindAllStringSubmatch(texts[i], -1) {
			for _, ext := range npmHookEndings {
				p := path.Join(path.Dir(paths[i]), m[1]) + ext
				if body, ok := byPath[p]; ok && loaded < npmHookMaxLoaded {
					delete(byPath, p)
					more, texts, paths = append(more, body), append(texts, body), append(paths, p)
					loaded++
					break
				}
			}
		}
	}
	return files, more
}

// npmInstallLines returns the preinstall, install and postinstall lines of the processor's
// "<hook>: <command>" hook text. Text not in that shape is returned whole.
func npmInstallLines(hooks string) string {
	var b strings.Builder
	for _, line := range strings.Split(hooks, "\n") {
		if k, _, ok := strings.Cut(line, ": "); ok && npmScriptKeyRe.MatchString(k) && !npmInstallHooks[k] {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}
