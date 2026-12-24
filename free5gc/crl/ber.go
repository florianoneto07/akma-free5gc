package main

import (
	"bufio"
	"fmt"
	"io"
)

// The BER of LDAP (RFC 4511 cl. 5.1): the directory reads requests with
// definite lengths, in the short or the long form, minimal or not, as the
// liblber of OpenLDAP sends them; the indefinite length and the constructed
// OCTET STRING are malformed. It writes the minimal form, TRUE as FF and no
// DEFAULT value.

// BER classes (X.690 cl. 8.1.2.2).
const (
	classUniversal   = 0
	classApplication = 1
	classContext     = 2
)

// Universal tags (X.690 cl. 8.4).
const (
	tagBoolean     = 1
	tagInteger     = 2
	tagOctetString = 4
	tagEnumerated  = 10
	tagSequence    = 16
	tagSet         = 17
)

// maxLengthOctets is the most octets of a length in the long form that the
// directory reads: the leading zeros of a length that is not minimal.
const maxLengthOctets = 8

// malformedError is a request that does not follow the BER of RFC 4511: the
// directory answers it with the Notice of Disconnection (cl. 4.1.1).
type malformedError struct{ reason string }

func (e *malformedError) Error() string { return e.reason }

func malformed(format string, args ...any) error {
	return &malformedError{reason: fmt.Sprintf(format, args...)}
}

// element is one BER element: its class, whether it is constructed, its tag
// number and its contents.
type element struct {
	class       int
	constructed bool
	tag         int
	value       []byte
}

func (e element) is(class int, constructed bool, tag int) bool {
	return e.class == class && e.constructed == constructed && e.tag == tag
}

// readLength reads a length after the identifier octet: the short form, or
// the long form with up to maxLengthOctets octets. next gives the octets.
func readLength(next func() (byte, error)) (int, error) {
	first, err := next()
	if err != nil {
		return 0, err
	}
	if first < 0x80 {
		return int(first), nil
	}
	if first == 0x80 {
		return 0, malformed("indefinite length")
	}
	count := int(first & 0x7f)
	if count > maxLengthOctets {
		return 0, malformed("length of %d octets", count)
	}
	length := 0
	for i := 0; i < count; i++ {
		b, err := next()
		if err != nil {
			return 0, err
		}
		if length > (1<<31-1)>>8 {
			return 0, malformed("length too large")
		}
		length = length<<8 | int(b)
	}
	return length, nil
}

// identifier reads the identifier octet: only the low tag numbers, up to 30,
// which are all that LDAP uses.
func identifier(b byte) (element, error) {
	e := element{class: int(b >> 6), constructed: b&0x20 != 0, tag: int(b & 0x1f)}
	if e.tag == 0x1f {
		return e, malformed("high tag number")
	}
	return e, nil
}

// readElement reads one element of data and returns the rest.
func readElement(data []byte) (element, []byte, error) {
	if len(data) == 0 {
		return element{}, nil, malformed("element missing")
	}
	e, err := identifier(data[0])
	if err != nil {
		return e, nil, err
	}
	pos := 1
	length, err := readLength(func() (byte, error) {
		if pos >= len(data) {
			return 0, malformed("length truncated")
		}
		pos++
		return data[pos-1], nil
	})
	if err != nil {
		return e, nil, err
	}
	if length > len(data)-pos {
		return e, nil, malformed("element of %d octets truncated", length)
	}
	if e.class == classUniversal && e.tag == tagOctetString && e.constructed {
		return e, nil, malformed("constructed OCTET STRING")
	}
	e.value = data[pos : pos+length]
	return e, data[pos+length:], nil
}

// elements reads all the elements of the contents of a constructed element.
func elements(data []byte) ([]element, error) {
	var out []element
	for len(data) > 0 {
		e, rest, err := readElement(data)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		data = rest
	}
	return out, nil
}

// readPDU reads one LDAPMessage from the connection and returns its contents:
// a SEQUENCE of at most limit octets. An error of the connection is returned
// as it is; a message that is not BER, as a malformedError.
func readPDU(r *bufio.Reader, limit int) ([]byte, error) {
	first, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if first != 0x30 {
		return nil, malformed("LDAPMessage is not a SEQUENCE")
	}
	length, err := readLength(r.ReadByte)
	if err != nil {
		return nil, err
	}
	if length > limit {
		return nil, malformed("LDAPMessage of %d octets, more than %d", length, limit)
	}
	pdu := make([]byte, length)
	if _, err = io.ReadFull(r, pdu); err != nil {
		return nil, err
	}
	return pdu, nil
}

// integer reads the contents of an INTEGER or an ENUMERATED, in the minimal
// form of X.690 cl. 8.3.2.
func integer(e element, tag int) (int64, error) {
	if !e.is(classUniversal, false, tag) {
		return 0, malformed("not an INTEGER or ENUMERATED")
	}
	v := e.value
	if len(v) == 0 || len(v) > 8 {
		return 0, malformed("INTEGER of %d octets", len(v))
	}
	if len(v) > 1 && (v[0] == 0 && v[1]&0x80 == 0 || v[0] == 0xff && v[1]&0x80 != 0) {
		return 0, malformed("INTEGER not minimal")
	}
	n := int64(int8(v[0]))
	for _, b := range v[1:] {
		n = n<<8 | int64(b)
	}
	return n, nil
}

// boolean reads a BOOLEAN: any octet other than zero is TRUE (X.690
// cl. 8.2.2).
func boolean(e element) (bool, error) {
	if !e.is(classUniversal, false, tagBoolean) || len(e.value) != 1 {
		return false, malformed("not a BOOLEAN")
	}
	return e.value[0] != 0, nil
}

// octets reads an OCTET STRING with the tag given: primitive only.
func octets(e element, class, tag int) ([]byte, error) {
	if !e.is(class, false, tag) {
		return nil, malformed("not an OCTET STRING")
	}
	return e.value, nil
}

// The writer.

func appendLength(dst []byte, n int) []byte {
	if n < 0x80 {
		return append(dst, byte(n))
	}
	var tmp [8]byte
	i := len(tmp)
	for ; n > 0; n >>= 8 {
		i--
		tmp[i] = byte(n)
	}
	dst = append(dst, 0x80|byte(len(tmp)-i))
	return append(dst, tmp[i:]...)
}

// tlv is an element with its contents.
func tlv(class int, constructed bool, tag int, parts ...[]byte) []byte {
	length := 0
	for _, p := range parts {
		length += len(p)
	}
	b := byte(class<<6 | tag)
	if constructed {
		b |= 0x20
	}
	out := appendLength([]byte{b}, length)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// integerBytes is the minimal two's complement of n.
func integerBytes(n int64) []byte {
	var out []byte
	for {
		out = append([]byte{byte(n)}, out...)
		if n >= -128 && n <= 127 {
			return out
		}
		n >>= 8
	}
}

func berInteger(n int64) []byte    { return tlv(classUniversal, false, tagInteger, integerBytes(n)) }
func berEnumerated(n int64) []byte { return tlv(classUniversal, false, tagEnumerated, integerBytes(n)) }
func berOctets(b []byte) []byte    { return tlv(classUniversal, false, tagOctetString, b) }
func berString(s string) []byte    { return berOctets([]byte(s)) }
func berSequence(parts ...[]byte) []byte {
	return tlv(classUniversal, true, tagSequence, parts...)
}
func berSet(parts ...[]byte) []byte { return tlv(classUniversal, true, tagSet, parts...) }
