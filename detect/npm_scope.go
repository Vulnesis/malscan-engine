package detect

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// npmHookKeyRE is an install hook written as a key in a manifest, not the word in program text.
var npmHookKeyRE = regexp.MustCompile(`["'](?:preinstall|install|postinstall|preprepare|prepare|postprepare|prepublishOnly)["']\s*:`)

// npmRootManifests returns every file of content that npm can read as the package.json of the package. The
// first folder of an archive has any name, so a package.json one folder down counts too.
func npmRootManifests(content, eco string) []string {
	fi := newFileIndex(content, eco)
	if fi == nil {
		return nil
	}
	var out []string
	var lines []string
	for _, s := range fi.segs {
		p := path.Clean(strings.ReplaceAll(s.path, "\\", "/"))
		if !strings.EqualFold(path.Base(p), "package.json") || strings.Count(p, "/") > 1 {
			continue
		}
		if lines == nil {
			lines = strings.Split(content, "\n")
		}
		out = append(out, strings.Join(lines[s.start:s.end], "\n"))
	}
	return out
}

// npmScripts returns the scripts of a package.json as npm reads them: a key is matched exactly, and the
// last of two equal keys counts. ok is false when the text cannot be read that way.
func npmScripts(manifest string) (scripts map[string]string, ok bool) {
	var doc, all map[string]json.RawMessage // a struct would match keys in any case
	if json.Unmarshal([]byte(manifest), &doc) != nil {
		return nil, false
	}
	if raw, found := doc["scripts"]; found && json.Unmarshal(raw, &all) != nil {
		return nil, false
	}
	scripts = map[string]string{}
	for k, raw := range all {
		var cmd string
		if json.Unmarshal(raw, &cmd) == nil && strings.TrimSpace(cmd) != "" {
			scripts[k] = cmd
		}
	}
	return scripts, true
}

// npmHooksFromManifest returns the install hooks of the package's own package.json in the
// processor's "<hook>: <command>" shape. ok is false when content has no marked root package.json
// that can be read, or more than one, so nothing is known about the hooks.
func npmHooksFromManifest(content, eco string) (hooks string, ok bool) {
	manifests := npmRootManifests(content, eco)
	if len(manifests) != 1 {
		return "", false
	}
	scripts, ok := npmScripts(manifests[0])
	if !ok {
		return "", false
	}
	var b strings.Builder
	for _, k := range []string{"preinstall", "install", "postinstall"} {
		if cmd := scripts[k]; cmd != "" {
			b.WriteString(k + ": " + strings.NewReplacer("\n", " ", "\r", " ").Replace(cmd) + "\n")
		}
	}
	return b.String(), true
}

const npmDownloaded = `(?:await\s+)?(?:\(\s*await\s+[\w$.]+\([\w$.]*\)\s*\)|[\w$.]+)\.arrayBuffer\(\s*\)`

var (
	npmAtobRE   = regexp.MustCompile(`\batob\s*\(`)
	npmBufferRE = regexp.MustCompile(`\bBuffer\.from\s*\(`)
	// npmSavesRE is the argument of Buffer.from when it is a download, with nothing done to the bytes.
	npmSavesRE = regexp.MustCompile(`^\s*(?:new\s+Uint8Array\(\s*)?(?:` + npmDownloaded + `|([A-Za-z_$][\w$]*))\s*\)?\s*\)\s*(?:$|[^\s.\[?])`)
	// npmAssignRE finds what each name is set to; group 2 is there when that is a download.
	npmAssignRE = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=\s*(` + npmDownloaded + `\s*(?:$|[^\s.\[?]))?`)
)

// npmDecodes reports whether JavaScript decodes a payload with atob or Buffer.from. Saving a download
// to a file, fs.writeFileSync(f, Buffer.from(await res.arrayBuffer())), decodes nothing, as long as the
// install does not go on to load or run a saved file. hooks are the install hook lines.
func npmDecodes(src, hooks string, files *fileIndex) bool {
	if npmAtobRE.MatchString(src) {
		return true
	}
	uses := npmBufferRE.FindAllStringIndex(src, -1)
	var downloads map[string]bool // names that hold a download and never anything else
	for _, m := range uses {
		arg := npmSavesRE.FindStringSubmatch(src[m[1]:min(len(src), m[1]+400)])
		if arg == nil || !npmWritesFile(src[max(0, m[0]-400):m[0]]) {
			return true
		}
		if arg[1] == "" {
			continue
		}
		if downloads == nil {
			downloads = map[string]bool{}
			for _, a := range npmAssignRE.FindAllStringSubmatch(src, -1) {
				was, seen := downloads[a[1]]
				downloads[a[1]] = a[2] != "" && (was || !seen)
			}
		}
		if !downloads[arg[1]] {
			return true
		}
	}
	return len(uses) > 0 && npmRunsSaved(src, hooks, files)
}
