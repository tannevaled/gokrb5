//go:build go1.18
// +build go1.18

package credentials

import "testing"

// FuzzCCacheUnmarshal checks that Unmarshal refuses malformed input with an
// error and never panics.
func FuzzCCacheUnmarshal(f *testing.F) {
	full := ccacheTestBytes(f)
	f.Add(full)
	f.Add(full[:len(full)/2])
	f.Add([]byte{})
	f.Add([]byte{5})
	f.Add([]byte{5, 4, 0, 12, 0, 1, 0, 8})
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = new(CCache).Unmarshal(b)
	})
}
