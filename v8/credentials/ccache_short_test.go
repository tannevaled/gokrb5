package credentials

import (
	"encoding/hex"
	"os"
	"testing"

	"github.com/jcmturner/gokrb5/v8/test/testdata"
)

func ccacheTestBytes(t testing.TB) []byte {
	t.Helper()
	b, err := hex.DecodeString(testdata.CCACHE_TEST)
	if err != nil {
		t.Fatal("Error decoding test data")
	}
	return b
}

// Unmarshal used to panic with an index out of range on input shorter than
// the fields it reads, an empty slice included.
func TestUnmarshalShortInput(t *testing.T) {
	t.Parallel()
	for name, b := range map[string][]byte{
		"nil":                       nil,
		"empty":                     {},
		"version byte missing":      {5},
		"no principal":              {5, 3},
		"version 4, no header":      {5, 4},
		"header length cut":         {5, 4, 0},
		"header field overruns":     {5, 4, 0, 12, 0, 1, 0xff, 0xff},
		"negative component count":  {5, 3, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff},
		"realm length overruns":     {5, 3, 0, 0, 0, 1, 0, 0, 0, 1, 0x7f, 0xff, 0xff, 0xff},
		"component count overruns":  {5, 3, 0, 0, 0, 1, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0},
		"realm cut inside its data": {5, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 'A'},
	} {
		c := new(CCache)
		if err := c.Unmarshal(b); err == nil {
			t.Errorf("%s: Unmarshal returned no error", name)
		}
	}
}

// Every prefix of a valid cache is read without panicking. Only the few that
// end exactly between two entries are valid caches themselves; the others end
// mid-field and must be refused.
func TestUnmarshalTruncatedAtEveryOffset(t *testing.T) {
	t.Parallel()
	full := ccacheTestBytes(t)
	if err := new(CCache).Unmarshal(full); err != nil {
		t.Fatalf("the complete cache does not parse: %v", err)
	}
	accepted := 0
	for n := 0; n < len(full); n++ {
		if new(CCache).Unmarshal(full[:n]) == nil {
			accepted++
		}
	}
	// The default principal and each of the 3 credentials end a valid prefix.
	if accepted > 4 {
		t.Errorf("%d truncated prefixes were accepted, at most 4 end on an entry boundary", accepted)
	}
}

// A count field larger than the data left must be refused before it is used
// to size an allocation.
func TestUnmarshalHugeCounts(t *testing.T) {
	t.Parallel()
	full := ccacheTestBytes(t)
	for i := 0; i+4 <= len(full); i++ {
		b := append([]byte(nil), full...)
		copy(b[i:], []byte{0x7f, 0xff, 0xff, 0xff})
		// Must return (error or not) without panicking or allocating 2 GiB
		// per element; the test binary would be killed if it did.
		_ = new(CCache).Unmarshal(b)
	}
}

func TestLoadCCacheEmptyFile(t *testing.T) {
	t.Parallel()
	f := t.TempDir() + "/empty"
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCCache(f); err == nil {
		t.Fatal("LoadCCache of an empty file returned no error")
	}
}
