package archive

import (
	"crypto/sha1" // #nosec G505 -- npm publishes sha1 for old versions; it is compared, not trusted
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// compare computes the published checksum over data. An integrity value can list more than one
// digest; any one that matches is a match. A value in no form it knows counts as not published.
func compare(data []byte, published string) Checksum {
	result := ChecksumNotPublished
	for _, v := range strings.Fields(published) {
		var got, want string
		if b64, ok := strings.CutPrefix(v, "sha512-"); ok {
			s := sha512.Sum512(data)
			got, want = base64.StdEncoding.EncodeToString(s[:]), b64
		} else if b64, ok := strings.CutPrefix(v, "sha256-"); ok {
			s := sha256.Sum256(data)
			got, want = base64.StdEncoding.EncodeToString(s[:]), b64
		} else if b64, ok := strings.CutPrefix(v, "sha1-"); ok {
			s := sha1.Sum(data) // #nosec G401 -- see the import
			got, want = base64.StdEncoding.EncodeToString(s[:]), b64
		} else {
			want = strings.ToLower(v)
			if _, err := hex.DecodeString(want); err != nil {
				continue
			}
			switch len(want) {
			case sha1.Size * 2:
				s := sha1.Sum(data) // #nosec G401 -- see the import
				got = hex.EncodeToString(s[:])
			case sha256.Size * 2:
				s := sha256.Sum256(data)
				got = hex.EncodeToString(s[:])
			case sha512.Size * 2:
				s := sha512.Sum512(data)
				got = hex.EncodeToString(s[:])
			default:
				continue
			}
		}
		if got == want {
			return ChecksumMatched
		}
		result = ChecksumMismatch
	}
	return result
}
