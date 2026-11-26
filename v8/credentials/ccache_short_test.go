package credentials

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"strings"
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
		if err := c.Unmarshal(b); !errors.Is(err, errShortCCache) {
			t.Errorf("%s: Unmarshal returned %v, want the short-read error", name, err)
		}
	}
}

// A bad first byte and a bad version are refused with their own errors, also
// when the rest of the data is a valid cache.
func TestUnmarshalBadMagicAndVersion(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		at   int
		val  byte
		want string
	}{
		"first byte":   {0, 4, "First byte does not equal 5"},
		"version zero": {1, 0, "not within 1 to 4"},
		"version five": {1, 5, "not within 1 to 4"},
	} {
		b := ccacheTestBytes(t)
		b[tc.at] = tc.val
		err := new(CCache).Unmarshal(b)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
	// A valid cache whose first byte is right parses.
	if err := new(CCache).Unmarshal(ccacheTestBytes(t)); err != nil {
		t.Errorf("valid cache: %v", err)
	}
}

// A failed parse reports the short read, and its principal is not filled from
// bytes after the failure.
func TestUnmarshalFailureKeepsFirstError(t *testing.T) {
	t.Parallel()
	// realm length 9 overruns; a component of length 1 follows.
	b := []byte{5, 3, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 9, 0, 0, 0, 1, 'x'}
	c := new(CCache)
	if err := c.Unmarshal(b); !errors.Is(err, errShortCCache) {
		t.Fatalf("got %v, want the short-read error", err)
	}
	if len(c.DefaultPrincipal.PrincipalName.NameString) != 0 {
		t.Errorf("components read after a failed realm: %v", c.DefaultPrincipal.PrincipalName.NameString)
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

// take and bound accept exactly the sizes the data can hold and refuse the
// next one, a negative size included.
func TestReaderTakeAndBoundLimits(t *testing.T) {
	t.Parallel()
	data := []byte{1, 2, 3, 4, 5, 6}
	for _, tc := range []struct {
		n  int
		ok bool
	}{{-1, false}, {0, true}, {6, true}, {7, false}} {
		r := &reader{b: data, e: binary.BigEndian}
		s := r.take(tc.n)
		if (r.err == nil) != tc.ok {
			t.Errorf("take(%d): err = %v, want ok=%v", tc.n, r.err, tc.ok)
		}
		if tc.ok && len(s) != tc.n {
			t.Errorf("take(%d) returned %d bytes", tc.n, len(s))
		}
		if !tc.ok && (s != nil || r.p != 0) {
			t.Errorf("take(%d) failed but returned %v and moved to %d", tc.n, s, r.p)
		}
	}
	// 6 bytes hold 3 items of 2 bytes, not 4.
	for _, tc := range []struct{ n, want int }{{-1, 0}, {0, 0}, {3, 3}, {4, 0}} {
		r := &reader{b: data, e: binary.BigEndian}
		got := r.bound(tc.n, 2)
		if got != tc.want {
			t.Errorf("bound(%d, 2) = %d, want %d", tc.n, got, tc.want)
		}
		if failed := r.err != nil; failed != (tc.n < 0 || tc.n > 3) {
			t.Errorf("bound(%d, 2): err = %v", tc.n, r.err)
		}
	}
}
