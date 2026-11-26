package credentials

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/types"
)

const (
	headerFieldTagKDCOffset = 1
)

// CCache is the file credentials cache as define here: https://web.mit.edu/kerberos/krb5-latest/doc/formats/ccache_file_format.html
type CCache struct {
	Version          uint8
	Header           header
	DefaultPrincipal principal
	Credentials      []*Credential
	Path             string
}

type header struct {
	length uint16
	fields []headerField
}

type headerField struct {
	tag    uint16
	length uint16
	value  []byte
}

// Credential cache entry principal struct.
type principal struct {
	Realm         string
	PrincipalName types.PrincipalName
}

// Credential holds a Kerberos client's ccache credential information.
type Credential struct {
	Client       principal
	Server       principal
	Key          types.EncryptionKey
	AuthTime     time.Time
	StartTime    time.Time
	EndTime      time.Time
	RenewTill    time.Time
	IsSKey       bool
	TicketFlags  asn1.BitString
	Addresses    []types.HostAddress
	AuthData     []types.AuthorizationDataEntry
	Ticket       []byte
	SecondTicket []byte
}

// LoadCCache loads a credential cache file into a CCache type.
func LoadCCache(cpath string) (*CCache, error) {
	c := new(CCache)
	b, err := os.ReadFile(cpath)
	if err != nil {
		return c, err
	}
	err = c.Unmarshal(b)
	return c, err
}

// Unmarshal a byte slice of credential cache data into CCache type.
func (c *CCache) Unmarshal(b []byte) error {
	// Every read below goes through r, which records the first short read
	// and returns zero values after it, so a truncated or hostile input is
	// reported as an error instead of an out-of-range panic.
	r := &reader{b: b, e: binary.BigEndian}
	//The first byte of the file always has the value 5
	if first := r.int8(); r.err == nil && first != 5 {
		return errors.New("Invalid credential cache data. First byte does not equal 5")
	}
	//Get credential cache version
	//The second byte contains the version number (1 to 4)
	c.Version = uint8(r.int8())
	if r.err != nil {
		return r.err
	}
	if c.Version < 1 || c.Version > 4 {
		return errors.New("Invalid credential cache data. Keytab version is not within 1 to 4")
	}
	//Version 1 or 2 of the file format uses native byte order for integer representations. Versions 3 & 4 always uses big-endian byte order
	r.e = binary.BigEndian
	if (c.Version == 1 || c.Version == 2) && isNativeEndianLittle() {
		r.e = binary.LittleEndian
	}
	if c.Version == 4 {
		err := parseHeader(r, c)
		if err != nil {
			return err
		}
	}
	c.DefaultPrincipal = parsePrincipal(r, c)
	for r.err == nil && r.p < len(b) {
		cred, err := parseCredential(r, c)
		if err != nil {
			return err
		}
		c.Credentials = append(c.Credentials, cred)
	}
	return r.err
}

func parseHeader(r *reader, c *CCache) error {
	if c.Version != 4 {
		return errors.New("Credentials cache version is not 4 so there is no header to parse.")
	}
	h := header{}
	h.length = uint16(r.int16())
	for r.err == nil && r.p <= int(h.length) {
		f := headerField{}
		f.tag = uint16(r.int16())
		f.length = uint16(r.int16())
		f.value = r.bytes(int(f.length))
		if r.err != nil {
			return r.err
		}
		if !f.valid() {
			return errors.New("Invalid credential cache header found")
		}
		h.fields = append(h.fields, f)
	}
	c.Header = h
	return r.err
}

// Parse the Keytab bytes of a principal into a Keytab entry's principal.
func parsePrincipal(r *reader, c *CCache) (princ principal) {
	if c.Version != 1 {
		//Name Type is omitted in version 1
		princ.PrincipalName.NameType = r.int32()
	}
	nc := int(r.int32())
	if c.Version == 1 {
		//In version 1 the number of components includes the realm. Minus 1 to make consistent with version 2
		nc--
	}
	lenRealm := r.int32()
	princ.Realm = string(r.bytes(int(lenRealm)))
	// Each component takes at least its 4 length bytes, so a count the
	// remaining input cannot hold is a short read, not a loop to run.
	nc = r.bound(nc, 4)
	for i := 0; i < nc && r.err == nil; i++ {
		l := r.int32()
		princ.PrincipalName.NameString = append(princ.PrincipalName.NameString, string(r.bytes(int(l))))
	}
	return princ
}

func parseCredential(r *reader, c *CCache) (cred *Credential, err error) {
	cred = new(Credential)
	cred.Client = parsePrincipal(r, c)
	cred.Server = parsePrincipal(r, c)
	key := types.EncryptionKey{}
	key.KeyType = int32(r.int16())
	if c.Version == 3 {
		//repeated twice in version 3
		key.KeyType = int32(r.int16())
	}
	key.KeyValue = r.data()
	cred.Key = key
	cred.AuthTime = r.timestamp()
	cred.StartTime = r.timestamp()
	cred.EndTime = r.timestamp()
	cred.RenewTill = r.timestamp()
	if ik := r.int8(); ik == 0 {
		cred.IsSKey = false
	} else {
		cred.IsSKey = true
	}
	cred.TicketFlags = types.NewKrbFlags()
	cred.TicketFlags.Bytes = r.bytes(4)
	// An address takes at least 6 bytes and an authorization data entry at
	// least 6: type (2) and length (4).
	l := r.bound(int(r.int32()), 6)
	cred.Addresses = make([]types.HostAddress, l, l)
	for i := range cred.Addresses {
		cred.Addresses[i] = r.address()
	}
	l = r.bound(int(r.int32()), 6)
	cred.AuthData = make([]types.AuthorizationDataEntry, l, l)
	for i := range cred.AuthData {
		cred.AuthData[i] = r.authDataEntry()
	}
	cred.Ticket = r.data()
	cred.SecondTicket = r.data()
	return cred, r.err
}

// GetClientPrincipalName returns a PrincipalName type for the client the credentials cache is for.
func (c *CCache) GetClientPrincipalName() types.PrincipalName {
	return c.DefaultPrincipal.PrincipalName
}

// GetClientRealm returns the reals of the client the credentials cache is for.
func (c *CCache) GetClientRealm() string {
	return c.DefaultPrincipal.Realm
}

// GetClientCredentials returns a Credentials object representing the client of the credentials cache.
func (c *CCache) GetClientCredentials() *Credentials {
	return &Credentials{
		username: c.DefaultPrincipal.PrincipalName.PrincipalNameString(),
		realm:    c.GetClientRealm(),
		cname:    c.DefaultPrincipal.PrincipalName,
	}
}

// Contains tests if the cache contains a credential for the provided server PrincipalName
func (c *CCache) Contains(p types.PrincipalName) bool {
	for _, cred := range c.Credentials {
		if cred.Server.PrincipalName.Equal(p) {
			return true
		}
	}
	return false
}

// GetEntry returns a specific credential for the PrincipalName provided.
func (c *CCache) GetEntry(p types.PrincipalName) (*Credential, bool) {
	cred := new(Credential)
	var found bool
	for i := range c.Credentials {
		if c.Credentials[i].Server.PrincipalName.Equal(p) {
			cred = c.Credentials[i]
			found = true
			break
		}
	}
	if !found {
		return cred, false
	}
	return cred, true
}

// GetEntries filters out configuration entries an returns a slice of credentials.
func (c *CCache) GetEntries() []*Credential {
	creds := make([]*Credential, 0)
	for _, cred := range c.Credentials {
		// Filter out configuration entries
		if strings.HasPrefix(cred.Server.Realm, "X-CACHECONF") {
			continue
		}
		creds = append(creds, cred)
	}
	return creds
}

func (h *headerField) valid() bool {
	// See https://web.mit.edu/kerberos/krb5-latest/doc/formats/ccache_file_format.html - Header format
	switch h.tag {
	case headerFieldTagKDCOffset:
		if h.length != 8 || len(h.value) != 8 {
			return false
		}
		return true
	}
	return false
}

// errShortCCache is the error of any read past the end of the credential
// cache data, and of any length or count field that the data cannot hold.
var errShortCCache = errors.New("Invalid credential cache data. Unexpected end of data")

// reader reads the fields of a credential cache from b at offset p, in byte
// order e. The first failed read sets err and is never overwritten; a failed
// read returns a zero value and does not advance p, so the caller checks err
// once at the end of a group of reads.
type reader struct {
	b   []byte
	p   int
	e   binary.ByteOrder
	err error
}

func (r *reader) remaining() int { return len(r.b) - r.p }

func (r *reader) fail() {
	if r.err == nil {
		r.err = errShortCCache
	}
}

// take returns the next n bytes, or nil and a recorded error if there are not
// n of them (n negative included).
func (r *reader) take(n int) []byte {
	if n < 0 || n > r.remaining() {
		r.fail()
		return nil
	}
	s := r.b[r.p : r.p+n]
	r.p += n
	return s
}

// bound returns n, the count of items that each take at least min bytes, or 0
// and a recorded error if n is negative or the data left cannot hold n of them.
// It keeps a hostile count from sizing an allocation or a loop.
func (r *reader) bound(n, min int) int {
	if n < 0 || n > r.remaining()/min {
		r.fail()
		return 0
	}
	return n
}

func (r *reader) data() []byte {
	l := r.int32()
	return r.bytes(int(l))
}

func (r *reader) address() types.HostAddress {
	a := types.HostAddress{}
	a.AddrType = int32(r.int16())
	a.Address = r.data()
	return a
}

func (r *reader) authDataEntry() types.AuthorizationDataEntry {
	a := types.AuthorizationDataEntry{}
	a.ADType = int32(r.int16())
	a.ADData = r.data()
	return a
}

// Read bytes representing a timestamp.
func (r *reader) timestamp() time.Time {
	return time.Unix(int64(r.int32()), 0)
}

// Read bytes representing an eight bit integer.
func (r *reader) int8() (i int8) {
	if s := r.take(1); s != nil {
		binary.Read(bytes.NewBuffer(s), r.e, &i)
	}
	return
}

// Read bytes representing a sixteen bit integer.
func (r *reader) int16() (i int16) {
	if s := r.take(2); s != nil {
		binary.Read(bytes.NewBuffer(s), r.e, &i)
	}
	return
}

// Read bytes representing a thirty two bit integer.
func (r *reader) int32() (i int32) {
	if s := r.take(4); s != nil {
		binary.Read(bytes.NewBuffer(s), r.e, &i)
	}
	return
}

func (r *reader) bytes(n int) []byte {
	s := r.take(n)
	out := make([]byte, len(s))
	copy(out, s)
	return out
}

func isNativeEndianLittle() bool {
	var x = 0x012345678
	var p = unsafe.Pointer(&x)
	var bp = (*[4]byte)(p)

	var endian bool
	if 0x01 == bp[0] {
		endian = false
	} else if (0x78 & 0xff) == (bp[0] & 0xff) {
		endian = true
	} else {
		// Default to big endian
		endian = false
	}
	return endian
}
