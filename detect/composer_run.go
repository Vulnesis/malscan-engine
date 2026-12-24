package detect

import "regexp"

var (
	// composerFixedRunRE is a command call whose whole argument is one fixed command of the project:
	// shell_exec('vendor/bin/testbench package:discover') is how Laravel packages set up their test bench.
	composerFixedRunRE = regexp.MustCompile(`\b(?:system|exec|shell_exec|passthru)\s*\(\s*(?:\\?["'])(?:php\s+)?(?:\./)?(?:vendor/bin/[\w-]+|artisan)(?:\s+[\w:=@-][\w:=@.-]*)*\s*(?:\\?["'])\s*\)`)
	// composerDownloadRE is a fixed download that passthru only shows: passthru('curl -LO https://...').
	composerDownloadRE = regexp.MustCompile(`\bpassthru\s*\(\s*(?:\\?["'])(?:curl|wget)(?:\s+(?:-[\w-]+|(?:https:)?[\w./\\-]+))+\s*(?:\\?["'])\s*\)`)
	composerRunRE      = regexp.MustCompile(composerRun)
)

// composerRun is what makes `php -r` run a payload: the name of a decoder, an evaluator or a function that
// runs a command, in any place, or a function that is named at run time. The rule in patterns.toml uses the
// same expression after `php -r`.
const composerRun = "(?i)(?:(?:\\b|\\\\[nrt])(?:eval|create_function|call_user_func(?:_array)?|base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec)\\b|(?:\\bassert|\\$\\w+)(?:\\s|\\\\+[nrt]|\\\\*/\\*.*?\\*\\\\*/|(?:#|//).*?\\\\+n)*\\(|[\"']assert\\\\?[\"']|`)"

// composerRunsFixedOnly reports whether every command that `php -r` runs on a composer.json line is a
// fixed one of the project itself. An argument that is a variable, a call, joined strings, or a script
// elsewhere under vendor/ is not.
func composerRunsFixedOnly(line string) bool {
	rest := composerDownloadRE.ReplaceAllString(composerFixedRunRE.ReplaceAllString(line, ""), "")
	loc := composerPHPRunRE.FindStringIndex(rest)
	return loc != nil && !composerRunRE.MatchString(rest[loc[0]:])
}

var composerPHPRunRE = regexp.MustCompile(`(?i)php\s+-r\s`)
