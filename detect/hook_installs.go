package detect

import (
	"regexp"
	"strings"
)

// HookInstallsPackageID marks an npm install hook that installs another package for the whole machine:
// `postinstall: npm install -g some-agent@latest`. A package says what it needs in its dependencies.
// A hook that puts a program on the machine instead is how one stolen release spreads another.
//
// It is a trigger, never evidence: honest build tools and companion programs do this too. A trigger blocks
// nothing and publishes nothing. NeedsReview tells a scanner to put the package before a person.
const HookInstallsPackageID = "HOOK-INSTALLS-PACKAGE"

// NeedsReview returns the findings that a person has to judge, because the rule finds what an attack
// does and an honest package can do too.
func NeedsReview(findings []Finding) []Finding {
	var out []Finding
	for _, f := range findings {
		switch f.ID {
		case HookInstallsPackageID, CargoConfigUseID, HookRunsDownloadID, HookRemoteCommandID, HookSendsEnvID, HookHiddenProgramID:
			out = append(out, f)
		}
	}
	return out
}

// analyzeHookInstalls reads the install hook lines ("postinstall: <command>") of an npm package.
func analyzeHookInstalls(hookLines string) []Finding {
	for _, line := range strings.Split(hookLines, "\n") {
		name, cmd, ok := strings.Cut(line, ": ")
		if !ok || !npmInstallHooks[strings.TrimSpace(name)] {
			continue
		}
		if installsPackage(cmd, 0, false) {
			f := qualifiedTrigger(HookInstallsPackageID, "behavioral",
				"The install hook installs another package for the whole machine. Installing this package therefore also installs a program that is not among its dependencies.")
			f.MatchedLine, f.Surface = trimSpace(line), SurfaceInstall
			return []Finding{f}
		}
	}
	return nil
}

// inlineExecRE is a command that inline script text runs: execSync('npm i -g x'), os.system("pip install x").
var inlineExecRE = regexp.MustCompile("\\b(?:exec|execSync|system|popen|run|call|check_call|check_output)\\s*\\(\\s*\\\\?(?:\"([^\"]*)\"|'([^']*)'|`([^`]*)`)")

// inlineSpawnRE is the same with the arguments in a list: spawn('npm', ['i', '-g', 'x']).
var inlineSpawnRE = regexp.MustCompile(`\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*["']([^"']+)["']\s*,\s*\[([^\]]*)\]`)

// globalEnvRE is a setting that has the effect of -g for the npm commands after it.
var globalEnvRE = regexp.MustCompile(`(?i)^npm_config_(?:global=(?:true|1)|location=global)$`)

// installsPackage reports whether a shell command line installs a named package for the machine.
// global says that the environment already asks npm for a global install.
func installsPackage(cmd string, depth int, global bool) bool {
	if depth > 3 {
		return false
	}
	for _, all := range shellCommands(cmd) {
		words := commandWords(all)
		here := global
		for _, w := range all[:len(all)-len(words)] {
			here = here || globalEnvRE.MatchString(w)
		}
		if len(words) == 0 {
			global = here // an assignment by itself holds for the commands after it
			continue
		}
		name, args := programName(words[0]), words[1:]
		switch name {
		case "export", "set", "setx", "declare", "typeset":
			for _, a := range args {
				global = global || globalEnvRE.MatchString(a)
			}
			continue
		case "node", "npm_node_execpath":
			// node "$npm_execpath" i -g x
			for i, a := range args {
				if !strings.HasPrefix(a, "-") {
					if n := programName(a); n == "npm" || n == "npm_execpath" {
						name, args = n, args[i+1:]
					}
					break
				}
			}
		case "python", "py":
			for i, a := range args { // python -m pip install x
				if a == "-m" && i+1 < len(args) && installerCall(programName(args[i+1]), args[i+2:], here) {
					return true
				}
			}
		}
		if installerCall(name, args, here) {
			return true
		}
		inner := strings.Join(args, " ")
		code := shellCode(name, args)
		if name == "eval" {
			code = inner
		}
		if code != "" && installsPackage(code, depth+1, here) {
			return true
		}
		switch name {
		case "sh", "bash", "zsh", "dash", "ash", "ksh", "cmd", "powershell", "pwsh", "eval", "node", "npm_node_execpath", "python", "py", "bun", "deno":
			for _, m := range inlineExecRE.FindAllStringSubmatch(inner, -1) {
				if installsPackage(m[1]+m[2]+m[3], depth+1, here) {
					return true
				}
			}
			for _, m := range inlineSpawnRE.FindAllStringSubmatch(inner, -1) {
				if installsPackage(m[1]+" "+strings.ReplaceAll(m[2], ",", " "), depth+1, here) {
					return true
				}
			}
		}
	}
	return false
}

// installerCall reports whether an installer is told to install a named package for the machine.
func installerCall(name string, args []string, global bool) bool {
	verb := func(names ...string) bool {
		for len(args) > 0 && strings.HasPrefix(args[0], "-") { // flags before the verb: npm -g install x
			n := 1
			if valueFlags[args[0]] {
				n = min(2, len(args))
			}
			args = args[n:]
		}
		if len(args) == 0 {
			return false
		}
		for _, n := range names {
			if args[0] == n {
				args = args[1:]
				return true
			}
		}
		return false
	}
	all := args
	switch name {
	case "npm", "pnpm", "npm_execpath":
		if name == "npm_execpath" && verb("global") { // yarn sets npm_execpath too
			return verb("add") && namesPackage(args)
		}
		return verb("install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add") && (global || globalFlag(all)) && namesPackage(args)
	case "bun":
		return verb("add", "install", "i", "a") && globalFlag(all) && namesPackage(args)
	case "yarn":
		return verb("global") && verb("add") && namesPackage(args)
	case "pip":
		return verb("install") && namesPackage(args)
	case "uv":
		return (verb("tool") && verb("install") || verb("pip") && verb("install")) && namesPackage(args)
	case "pipx", "cargo", "go", "gem", "brew":
		return verb("install") && namesPackage(args)
	}
	return false
}

func globalFlag(args []string) bool {
	for i, a := range args {
		switch {
		case a == "--global", a == "--global=true", a == "--location=global",
			a == "--location" && i+1 < len(args) && args[i+1] == "global":
			return true
		case len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.Contains(a, "g") && len(a) <= 4:
			return true // -g, or joined with other short flags: -fg
		}
	}
	return false
}

// valueFlags take the next word as their value, so that word is no package.
var valueFlags = map[string]bool{
	"--prefix": true, "-C": true, "--dir": true, "--registry": true, "--cache": true, "--loglevel": true, "--userconfig": true,
	"--omit": true, "--include": true, "--tag": true, "-w": true, "--workspace": true, "--location": true,
	"-r": true, "--requirement": true, "-c": true, "--constraint": true, "-i": true, "--index-url": true,
	"--extra-index-url": true, "-t": true, "--target": true, "--path": true, "--root": true, "-e": true, "--editable": true, "--python": true,
}

// namesPackage reports whether one of the arguments is a package that is not a folder or file here.
func namesPackage(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if valueFlags[a] {
				i++
			}
			continue
		}
		if a == "" || strings.HasPrefix(a, ".") || strings.HasPrefix(a, "/") || strings.HasPrefix(a, "file:") || a == "$PWD" || a == "$INIT_CWD" {
			continue
		}
		return true
	}
	return false
}
