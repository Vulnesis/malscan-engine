package detect

import (
	"regexp"
	"strings"
)

const (
	// HookRunsDownloadID marks an npm install hook that downloads a text and runs it: the server decides,
	// at each install, what the computer does.
	HookRunsDownloadID = "JS-HOOK-RUNS-DOWNLOAD"
	// HookRemoteCommandID marks an npm install hook that puts the entries of a downloaded list into a shell
	// command, where an entry can hold a command of its own.
	HookRemoteCommandID = "JS-HOOK-REMOTE-COMMAND"
	// HookSendsEnvID marks an npm install hook that sends the whole environment to a server. It can hold
	// every login of a build.
	HookSendsEnvID = "HOOK-SENDS-ENVIRONMENT"
	// HookHiddenProgramID marks an npm install hook that works out, while it runs, which function of
	// child_process it calls, and gives it a value that it waited for.
	HookHiddenProgramID = "JS-HOOK-HIDDEN-PROGRAM"
)

var (
	netProgramRE = regexp.MustCompile(`\b(?:curl|wget|nc|ncat|netcat)\b`)
	// envToNetRE is a shell command that prints the environment into a program that sends it.
	envToNetRE = regexp.MustCompile("(?:^|[|;&(`\"'\\s])(?:env|printenv|set|export -p)\\s*(?:\\|[^|;&\\n]*){0,4}\\|\\s*(?:curl|wget|nc|ncat|netcat)\\b" +
		"|\\b(?:curl|wget)\\b[^\\n;]*(?:\\$\\(|`)\\s*(?:env|printenv|set)\\s*(?:\\||\\)|`)")
)

// shellSendsEnv returns the offset of a shell command in src that sends the environment to a server, or -1.
func shellSendsEnv(src string) int {
	for _, m := range envToNetRE.FindAllStringIndex(src, -1) {
		start := strings.LastIndexByte(src[:m[0]], '\n') + 1
		if line, _, _ := strings.Cut(src[start:], "\n"); !IsCommentLine(line) {
			return m[0]
		}
	}
	return -1
}

// analyzeHookDownloads reads the code that the install hooks run: the files, and the text after node -e.
// All findings are triggers for NeedsReview; neither publishes nor blocks.
func analyzeHookDownloads(hookLines string, files []string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(id, desc, src string, at int) {
		if at < 0 || seen[id] {
			return
		}
		seen[id] = true
		f := qualifiedTrigger(id, "behavioral", desc)
		line := src[strings.LastIndexByte(src[:at], '\n')+1:]
		line, _, _ = strings.Cut(line, "\n")
		f.MatchedLine, f.Surface = trimSpace(line), SurfaceInstall
		out = append(out, f)
	}
	const env = "The install hook sends the whole environment of the process to a server. In a build it can hold logins and keys."
	install := npmInstallLines(hookLines)
	add(HookSendsEnvID, env, install, shellSendsEnv(install))
	budget, read := jsMaxWork, map[string]bool{}
	for _, src := range append(inlineNodeCode(hookLines), files...) {
		if read[src] { // the versions of a package often have the same hook
			continue
		}
		read[src] = true
		flows := jsFollow(src, &budget)
		add(HookRunsDownloadID, "The install hook downloads a text and runs it as a command or as code. The server decides at each install what the computer runs.", src, flows.runs)
		add(HookRemoteCommandID, "The install hook puts entries of a downloaded list into a shell command. An entry can hold a command of its own.", src, flows.inCommand)
		add(HookSendsEnvID, env, src, flows.sendsEnv)
		add(HookHiddenProgramID, "The install hook starts a program through a function whose name is hidden, with a value that another call gave it.", src, flows.hidden)
		add(HookSendsEnvID, env, src, shellSendsEnv(src))
	}
	return out
}

// inlineNodeCode returns the code of `node -e "..."` in the install hook lines.
func inlineNodeCode(hookLines string) []string {
	var out []string
	for _, line := range strings.Split(hookLines, "\n") {
		name, cmd, ok := strings.Cut(line, ": ")
		if !ok || !npmInstallHooks[strings.TrimSpace(name)] {
			continue
		}
		for _, words := range shellCommands(cmd) {
			words = commandWords(words)
			if len(words) == 0 || programName(words[0]) != "node" {
				continue
			}
			for i, w := range words[1:] {
				if (w == "-e" || w == "--eval" || w == "-p" || w == "--print" || w == "-pe") && i+2 < len(words) {
					out = append(out, words[i+2])
					break
				}
			}
		}
	}
	return out
}
