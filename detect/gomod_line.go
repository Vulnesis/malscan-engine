package detect

import "regexp"

// goModModuleRE is a go.mod line that names a module and nothing else, or a go.sum line:
// `github.com/pin/tftp v2.1.0+incompatible`. The Go processor passes go.mod as the install surface, and a
// module that depends on a TFTP library does not run tftp.
var goModModuleRE = regexp.MustCompile(`^(?:(?:require|replace|exclude)\s+)?` + goModPath + `(?:\s+v\d[\w.+-]*|(?:\s+v\d[\w.+-]*)?\s+=>\s+[\w.~/-]+(?:\s+v\d[\w.+-]*)?)(?:/go\.mod)?(?:\s+h1:[\w+/=]+)?(?:\s*// indirect)?$`)

const goModPath = `[\w-]+(?:\.[\w-]+)+/[\w.~/-]+`
