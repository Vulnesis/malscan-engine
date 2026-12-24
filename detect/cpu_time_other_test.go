//go:build !unix

package detect

import "time"

var testStart = time.Now()

// cpuTime is the time since the start where the processor time is not known.
func cpuTime() time.Duration { return time.Since(testStart) }
