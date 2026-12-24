package detect

import (
	"encoding/json"
	"path"
	"strings"
)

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
