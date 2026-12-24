package main

import (
	"bufio"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The directory of RFC 4511 for the CAs of the configuration (TS 33.310
// cl. 6.1a), read only and without TLS (TS 33.310 cl. 7.1, NOTE 1): one entry
// per CA, with the DN of its subject, the object classes cRLDistributionPoint
// and pkiCA, its cn and its CRL in certificateRevocationList;binary (RFC 4523
// cl. 2.2, 4.4 and 5), the last one that passed the checks, as over HTTP; and
// the root DSE (RFC 4512 cl. 5.1).

const (
	// ldapMaxPDU is the largest LDAPMessage that the directory reads.
	ldapMaxPDU = 64 << 10
	// ldapMaxConns is how many connections the directory serves at a time;
	// the ones beyond are closed when they arrive.
	ldapMaxConns = 32
	// ldapIdle closes a connection without a request for that long.
	ldapIdle = 30 * time.Second
)

// Result codes (RFC 4511 cl. 4.1.9 and Appendix A).
const (
	resultSuccess                      = 0
	resultProtocolError                = 2
	resultAuthMethodNotSupported       = 7
	resultUnavailableCriticalExtension = 12
	resultNoSuchObject                 = 32
	resultInvalidDNSyntax              = 34
	resultInvalidCredentials           = 49
	resultUnwillingToPerform           = 53
)

var resultNames = map[int]string{
	resultSuccess: "success", resultProtocolError: "protocolError",
	resultAuthMethodNotSupported: "authMethodNotSupported", resultUnavailableCriticalExtension: "unavailableCriticalExtension",
	resultNoSuchObject: "noSuchObject", resultInvalidDNSyntax: "invalidDNSyntax",
	resultInvalidCredentials: "invalidCredentials", resultUnwillingToPerform: "unwillingToPerform",
}

// The tags of the protocolOp, of the class APPLICATION (RFC 4511 cl. 4.2).
const (
	opBindRequest       = 0
	opBindResponse      = 1
	opUnbindRequest     = 2
	opSearchRequest     = 3
	opSearchResultEntry = 4
	opSearchResultDone  = 5
	opModifyRequest     = 6
	opAddRequest        = 8
	opDelRequest        = 10
	opModifyDNRequest   = 12
	opCompareRequest    = 14
	opAbandonRequest    = 16
	opExtendedRequest   = 23
	opExtendedResponse  = 24
)

// writeOps are the operations that the directory refuses, read only, by the
// tag of the request; the response has the next tag.
var writeOps = map[int]string{
	opModifyRequest: "modify", opAddRequest: "add", opDelRequest: "delete",
	opModifyDNRequest: "modify DN", opCompareRequest: "compare",
}

const (
	oidStartTLS              = "1.3.6.1.4.1.1466.20037"
	oidNoticeOfDisconnection = "1.3.6.1.4.1.1466.20036"
)

// The scopes of a search (RFC 4511 cl. 4.5.1.2).
const (
	scopeBaseObject   = 0
	scopeSingleLevel  = 1
	scopeWholeSubtree = 2
)

var scopeNames = map[int64]string{
	scopeBaseObject: "baseObject", scopeSingleLevel: "singleLevel", scopeWholeSubtree: "wholeSubtree",
}

func scopeName(scope int64) string {
	if name, ok := scopeNames[scope]; ok {
		return name
	}
	return strconv.FormatInt(scope, 10)
}

// attributeTypes are the attribute types of the directory, by their names
// in lower case and by their OIDs (RFC 4512 cl. 5.1; RFC 4519; RFC 4523).
var attributeTypes = map[string]string{
	"objectclass": "objectClass", "2.5.4.0": "objectClass",
	"cn": "cn", "commonname": "cn", "2.5.4.3": "cn",
	"certificaterevocationlist": "certificateRevocationList", "2.5.4.39": "certificateRevocationList",
	"supportedldapversion": "supportedLDAPVersion", "1.3.6.1.4.1.1466.101.120.15": "supportedLDAPVersion",
	"namingcontexts": "namingContexts", "1.3.6.1.4.1.1466.101.120.5": "namingContexts",
}

// objectClassOIDs name the object classes of the entries by their OIDs, for
// an equality filter with the OID (RFC 4512 cl. 2.4.1; RFC 4523 cl. 5).
var objectClassOIDs = map[string]string{"2.5.6.0": "top", "2.5.6.19": "cRLDistributionPoint", "2.5.6.22": "pkiCA"}

// description is an attribute description (RFC 4512 cl. 2.5): the name of a
// type of the directory, empty for an unknown type, and its options in lower
// case.
type description struct {
	name    string
	options []string
}

func parseDescription(s string) description {
	parts := strings.Split(s, ";")
	d := description{name: attributeTypes[strings.ToLower(parts[0])]}
	for _, option := range parts[1:] {
		d.options = append(d.options, strings.ToLower(option))
	}
	return d
}

// attribute is an attribute of an entry.
type attribute struct {
	name        string
	options     []string
	values      [][]byte
	operational bool
}

func (a attribute) description() string {
	return strings.Join(append([]string{a.name}, a.options...), ";")
}

// of says whether the attribute is of the description: the same type, and
// the options of the description among its own. certificateRevocationList is
// so certificateRevocationList;binary, the only form of its values (RFC 4523
// cl. 2.2).
func (a attribute) of(d description) bool {
	if d.name == "" || d.name != a.name {
		return false
	}
	for _, option := range d.options {
		found := false
		for _, own := range a.options {
			found = found || own == option
		}
		if !found {
			return false
		}
	}
	return true
}

type dirEntry struct {
	dn    string
	attrs []attribute
}

// The filters (RFC 4511 cl. 4.5.1.7): the directory evaluates the present, the
// equalityMatch on objectClass and on cn, and the and, the or and the not of
// them; the others are Undefined.
const (
	filterAnd      = 0
	filterOr       = 1
	filterNot      = 2
	filterEquality = 3
	filterPresent  = 7
)

type truth int

const (
	isFalse truth = iota
	isTrue
	isUndefined
)

type filter struct {
	tag   int
	known bool
	subs  []filter
	desc  description
	value []byte
}

// parseFilter reads a filter; the size of the message bounds its nesting.
func parseFilter(e element) (filter, error) {
	if e.class != classContext {
		return filter{}, malformed("filter of class %d", e.class)
	}
	f := filter{tag: e.tag}
	switch e.tag {
	case filterAnd, filterOr, filterNot:
		if !e.constructed {
			return f, malformed("filter %d not constructed", e.tag)
		}
		subs, err := elements(e.value)
		if err != nil {
			return f, err
		}
		if e.tag == filterNot && len(subs) != 1 {
			return f, malformed("not of %d filters", len(subs))
		}
		for _, sub := range subs {
			s, err := parseFilter(sub)
			if err != nil {
				return f, err
			}
			f.subs = append(f.subs, s)
		}
		f.known = true
	case filterEquality:
		parts, err := elements(e.value)
		if err != nil {
			return f, err
		}
		if !e.constructed || len(parts) != 2 {
			return f, malformed("equalityMatch not an AttributeValueAssertion")
		}
		desc, err := octets(parts[0], classUniversal, tagOctetString)
		if err != nil {
			return f, err
		}
		if f.value, err = octets(parts[1], classUniversal, tagOctetString); err != nil {
			return f, err
		}
		f.desc, f.known = parseDescription(string(desc)), true
	case filterPresent:
		if e.constructed {
			return f, malformed("present constructed")
		}
		f.desc, f.known = parseDescription(string(e.value)), true
	default:
		// substrings, greaterOrEqual, lessOrEqual, approxMatch,
		// extensibleMatch and the filters of later versions: read, and
		// Undefined.
		if e.constructed {
			if err := wellFormed(e.value); err != nil {
				return f, err
			}
		}
	}
	return f, nil
}

func (f filter) eval(e *dirEntry) truth {
	if !f.known {
		return isUndefined
	}
	switch f.tag {
	case filterAnd, filterOr:
		// The empty and is TRUE, the empty or FALSE (RFC 4526).
		stop, out := isFalse, isTrue
		if f.tag == filterOr {
			stop, out = isTrue, isFalse
		}
		for _, sub := range f.subs {
			switch sub.eval(e) {
			case stop:
				return stop
			case isUndefined:
				out = isUndefined
			}
		}
		return out
	case filterNot:
		switch f.subs[0].eval(e) {
		case isTrue:
			return isFalse
		case isFalse:
			return isTrue
		}
		return isUndefined
	case filterPresent:
		for _, a := range e.attrs {
			if a.of(f.desc) {
				return isTrue
			}
		}
		return isFalse
	}
	// equalityMatch: only objectClass and cn, without options, have an
	// equality rule here, both without case (RFC 4517 cl. 4.2.15 and 4.2.26).
	if f.desc.name != "objectClass" && f.desc.name != "cn" || len(f.desc.options) > 0 {
		return isUndefined
	}
	want := string(f.value)
	if name, ok := objectClassOIDs[want]; ok && f.desc.name == "objectClass" {
		want = name
	}
	for _, a := range e.attrs {
		if a.name != f.desc.name {
			continue
		}
		for _, v := range a.values {
			if strings.EqualFold(string(v), want) {
				return isTrue
			}
		}
	}
	return isFalse
}

// selection is the attributes that a search asks for (RFC 4511 cl. 4.5.1.8;
// RFC 3673): none with only "1.1"; all the user ones with none named or with
// "*"; all the operational ones with "+"; the named ones; the unknown names
// ignored.
type selection struct {
	none, user, operational bool
	named                   []description
}

func parseSelection(list []string) selection {
	if len(list) == 0 {
		return selection{user: true}
	}
	if len(list) == 1 && list[0] == "1.1" {
		return selection{none: true}
	}
	var s selection
	for _, item := range list {
		switch item {
		case "*":
			s.user = true
		case "+":
			s.operational = true
		case "1.1":
		default:
			if d := parseDescription(item); d.name != "" {
				s.named = append(s.named, d)
			}
		}
	}
	return s
}

func (s selection) wants(a attribute) bool {
	if s.none {
		return false
	}
	if a.operational && s.operational || !a.operational && s.user {
		return true
	}
	for _, d := range s.named {
		if a.of(d) {
			return true
		}
	}
	return false
}

// The DNs (RFC 4514).

// dnAttr is an attribute of an RDN: its type, as an OID or, unknown, as its
// name in lower case, and its value.
type dnAttr struct{ typ, value string }

type rdn []dnAttr

// dnTypes are the names of the attribute types of a DN (RFC 4514 cl. 3;
// RFC 4519).
var dnTypes = map[string]string{
	"cn": "2.5.4.3", "c": "2.5.4.6", "l": "2.5.4.7", "st": "2.5.4.8", "street": "2.5.4.9",
	"o": "2.5.4.10", "ou": "2.5.4.11", "dc": "0.9.2342.19200300.100.1.25", "uid": "0.9.2342.19200300.100.1.1",
	"serialnumber": "2.5.4.5", "postalcode": "2.5.4.17",
}

var errDNSyntax = errors.New("invalid DN syntax")

// dnType reads the type of an attribute of a DN: a descriptor or a numeric
// OID (RFC 4512 cl. 1.4).
func dnType(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	if s[0] >= '0' && s[0] <= '9' {
		for _, part := range strings.Split(s, ".") {
			if part == "" || strings.Trim(part, "0123456789") != "" || len(part) > 1 && part[0] == '0' {
				return "", false
			}
		}
		return s, true
	}
	for i, c := range s {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !letter && (i == 0 || !(c >= '0' && c <= '9' || c == '-')) {
			return "", false
		}
	}
	name := strings.ToLower(s)
	if oid, ok := dnTypes[name]; ok {
		return oid, true
	}
	return name, true
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// dnValue reads the value of an attribute of a DN from s[i:], up to the
// "," or "+" after it, or the end; the spaces around it that are not escaped
// are not part of it.
func dnValue(s string, i int) (string, int, error) {
	for i < len(s) && s[i] == ' ' {
		i++
	}
	if i < len(s) && s[i] == '#' {
		// The BER of the value, in hex (RFC 4514 cl. 2.4 and 3).
		j := i + 1
		for j < len(s) && isHex(s[j]) {
			j++
		}
		raw, err := hex.DecodeString(s[i+1 : j])
		if err != nil || len(raw) == 0 {
			return "", 0, errDNSyntax
		}
		for j < len(s) && s[j] == ' ' {
			j++
		}
		if j < len(s) && s[j] != ',' && s[j] != '+' {
			return "", 0, errDNSyntax
		}
		e, rest, err := readElement(raw)
		if err != nil || len(rest) > 0 || e.constructed {
			return "", 0, errDNSyntax
		}
		return string(e.value), j, nil
	}
	var b []byte
	end := 0 // the length of b up to its last octet that is not a space
	for i < len(s) {
		c := s[i]
		switch {
		case c == ',' || c == '+':
			return string(b[:end]), i, nil
		case c == '\\':
			switch {
			case i+1 < len(s) && strings.IndexByte(" \"#+,;<=>\\", s[i+1]) >= 0:
				b = append(b, s[i+1])
				i += 2
			case i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
				v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
				b = append(b, byte(v))
				i += 3
			default:
				return "", 0, errDNSyntax
			}
			end = len(b)
		case c == '"' || c == ';' || c == '<' || c == '>' || c == 0:
			return "", 0, errDNSyntax
		default:
			b = append(b, c)
			i++
			if c != ' ' {
				end = len(b)
			}
		}
	}
	return string(b[:end]), i, nil
}

// parseDN reads a DN in the string form of RFC 4514, its first RDN first. The
// spaces around the separators are allowed, as RFC 4514 cl. 3 lets an
// implementation do.
func parseDN(s string) ([]rdn, error) {
	var dn []rdn
	var current rdn
	for i := 0; ; {
		j := strings.IndexByte(s[i:], '=')
		if j < 0 {
			return nil, errDNSyntax
		}
		typ, ok := dnType(strings.TrimSpace(s[i : i+j]))
		if !ok {
			return nil, errDNSyntax
		}
		value, next, err := dnValue(s, i+j+1)
		if err != nil {
			return nil, err
		}
		current = append(current, dnAttr{typ: typ, value: value})
		if next == len(s) {
			return append(dn, current), nil
		}
		if s[next] == ',' {
			dn = append(dn, current)
			current = nil
		}
		i = next + 1
	}
}

func sameRDN(a, b rdn) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		found := false
		for _, y := range b {
			found = found || x.typ == y.typ && strings.EqualFold(x.value, y.value)
		}
		if !found {
			return false
		}
	}
	return true
}

// under says whether dn is base or below it: its last RDNs are the ones of
// base.
func under(dn, base []rdn) bool {
	if len(dn) < len(base) {
		return false
	}
	offset := len(dn) - len(base)
	for i := range base {
		if !sameRDN(dn[offset+i], base[i]) {
			return false
		}
	}
	return true
}

// caEntry is the entry of a CA.
type caEntry struct {
	ca  *authority
	dn  string
	rdn []rdn
	cn  string
}

// directory serves the entries of the CAs.
type directory struct {
	cas      []caEntry
	log      *logger
	now      func() time.Time
	idle     time.Duration
	maxConns int

	mu       sync.Mutex
	listener net.Listener
	conns    map[net.Conn]struct{}
	closed   bool
}

func newDirectory(cas []*authority, log *logger) (*directory, error) {
	d := &directory{log: log, now: time.Now, idle: ldapIdle, maxConns: ldapMaxConns, conns: map[net.Conn]struct{}{}}
	for _, a := range cas {
		var subject pkix.RDNSequence
		if rest, err := asn1.Unmarshal(a.cert.RawSubject, &subject); err != nil || len(rest) > 0 {
			return nil, fmt.Errorf("CA %s: subject not readable", a.name)
		}
		if a.cert.Subject.CommonName == "" {
			// The cn is mandatory in cRLDistributionPoint (RFC 4523 cl. 5).
			return nil, fmt.Errorf("CA %s: no CN in the subject", a.name)
		}
		e := caEntry{ca: a, dn: subject.String(), cn: a.cert.Subject.CommonName}
		for i := len(subject) - 1; i >= 0; i-- {
			var r rdn
			for _, atv := range subject[i] {
				r = append(r, dnAttr{typ: atv.Type.String(), value: fmt.Sprint(atv.Value)})
			}
			e.rdn = append(e.rdn, r)
		}
		d.cas = append(d.cas, e)
	}
	return d, nil
}

func (d *directory) entryOf(c caEntry) *dirEntry {
	e := &dirEntry{dn: c.dn, attrs: []attribute{
		{name: "objectClass", values: [][]byte{[]byte("top"), []byte("cRLDistributionPoint"), []byte("pkiCA")}},
		{name: "cn", values: [][]byte{[]byte(c.cn)}},
	}}
	if crl := c.ca.current(d.now(), d.log); crl != nil {
		e.attrs = append(e.attrs, attribute{name: "certificateRevocationList", options: []string{"binary"},
			values: [][]byte{crl.list.Raw}})
	}
	return e
}

// rootDSE has the LDAP version and the DNs of the entries as operational
// attributes (RFC 4512 cl. 5.1).
func (d *directory) rootDSE() *dirEntry {
	contexts := make([][]byte, len(d.cas))
	for i, c := range d.cas {
		contexts[i] = []byte(c.dn)
	}
	return &dirEntry{attrs: []attribute{
		{name: "objectClass", values: [][]byte{[]byte("top")}},
		{name: "supportedLDAPVersion", values: [][]byte{[]byte("3")}, operational: true},
		{name: "namingContexts", values: contexts, operational: true},
	}}
}

// serve accepts the connections until close.
func (d *directory) serve(l net.Listener) {
	d.mu.Lock()
	d.listener = l
	closed := d.closed
	d.mu.Unlock()
	if closed {
		_ = l.Close()
		return
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			d.log.warnf("LDAP connection not accepted: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !d.track(conn) {
			d.log.warnf("LDAP connection from %s closed: more than %d connections", conn.RemoteAddr(), d.maxConns)
			_ = conn.Close()
			continue
		}
		go d.session(conn)
	}
}

func (d *directory) track(conn net.Conn) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || len(d.conns) >= d.maxConns {
		return false
	}
	d.conns[conn] = struct{}{}
	return true
}

func (d *directory) untrack(conn net.Conn) {
	d.mu.Lock()
	delete(d.conns, conn)
	d.mu.Unlock()
	_ = conn.Close()
}

// close stops the directory: the listener and the connections.
func (d *directory) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.listener != nil {
		_ = d.listener.Close()
	}
	for conn := range d.conns {
		_ = conn.Close()
	}
}

// message is an LDAPMessage (RFC 4511 cl. 4.1.1).
type message struct {
	id       int64
	op       element
	critical string // the OID of the first critical control
}

func parseMessage(pdu []byte) (message, error) {
	var m message
	parts, err := elements(pdu)
	if err != nil {
		return m, err
	}
	if len(parts) < 2 || len(parts) > 3 {
		return m, malformed("LDAPMessage of %d elements", len(parts))
	}
	if m.id, err = integer(parts[0], tagInteger); err != nil {
		return m, err
	}
	// The zero is of the unsolicited notifications of the server
	// (cl. 4.1.1.1).
	if m.id <= 0 || m.id > 1<<31-1 {
		return m, malformed("messageID %d", m.id)
	}
	if m.op = parts[1]; m.op.class != classApplication {
		return m, malformed("protocolOp of class %d", m.op.class)
	}
	if len(parts) == 3 {
		if !parts[2].is(classContext, true, 0) {
			return m, malformed("controls expected")
		}
		if m.critical, err = criticalControl(parts[2].value); err != nil {
			return m, err
		}
	}
	return m, nil
}

// criticalControl reads the controls (cl. 4.1.11) and returns the OID of the
// first critical one.
func criticalControl(data []byte) (string, error) {
	list, err := elements(data)
	if err != nil {
		return "", err
	}
	critical := ""
	for _, c := range list {
		if !c.is(classUniversal, true, tagSequence) {
			return "", malformed("control not a SEQUENCE")
		}
		fields, err := elements(c.value)
		if err != nil {
			return "", err
		}
		if len(fields) == 0 || len(fields) > 3 {
			return "", malformed("control of %d elements", len(fields))
		}
		oid, err := octets(fields[0], classUniversal, tagOctetString)
		if err != nil {
			return "", err
		}
		rest := fields[1:]
		isCritical := false
		if len(rest) > 0 && rest[0].is(classUniversal, false, tagBoolean) {
			if isCritical, err = boolean(rest[0]); err != nil {
				return "", err
			}
			rest = rest[1:]
		}
		if len(rest) > 1 {
			return "", malformed("control of %d elements", len(fields))
		}
		if len(rest) == 1 {
			if _, err = octets(rest[0], classUniversal, tagOctetString); err != nil {
				return "", err
			}
		}
		if isCritical && critical == "" {
			critical = string(oid)
		}
	}
	return critical, nil
}

// wellFormed says whether data is a list of BER elements, and the contents of
// each constructed one too.
func wellFormed(data []byte) error {
	list, err := elements(data)
	if err != nil {
		return err
	}
	for _, e := range list {
		if e.constructed {
			if err = wellFormed(e.value); err != nil {
				return err
			}
		}
	}
	return nil
}

// session serves one connection: the requests in turn, until the unbind, the
// end of the connection, the idle time or a malformed message.
func (d *directory) session(conn net.Conn) {
	defer d.untrack(conn)
	from := conn.RemoteAddr().String()
	r := bufio.NewReader(conn)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(d.idle))
		pdu, err := readPDU(r, ldapMaxPDU)
		var keep bool
		if err == nil {
			var m message
			if m, err = parseMessage(pdu); err == nil {
				keep, err = d.handle(conn, from, m)
			}
		}
		var bad *malformedError
		if errors.As(err, &bad) {
			d.disconnect(conn, from, bad.reason)
			return
		}
		if err != nil || !keep {
			return
		}
	}
}

func (d *directory) write(conn net.Conn, id int64, op []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(d.idle))
	_, err := conn.Write(berSequence(berInteger(id), op))
	return err
}

// respond writes an LDAPResult in the response of the tag given.
func (d *directory) respond(conn net.Conn, id int64, tag, code int, matched, diagnostic string) error {
	return d.write(conn, id, tlv(classApplication, true, tag,
		berEnumerated(int64(code)), berString(matched), berString(diagnostic)))
}

// disconnect sends the Notice of Disconnection with protocolError (RFC 4511
// cl. 4.1.1 and 4.4.1); the connection is closed after it.
func (d *directory) disconnect(conn net.Conn, from, reason string) {
	d.log.warnf("LDAP connection from %s closed: protocolError (%d): %s", from, resultProtocolError, reason)
	_ = d.write(conn, 0, tlv(classApplication, true, opExtendedResponse,
		berEnumerated(resultProtocolError), berString(""), berString(reason),
		tlv(classContext, false, 10, []byte(oidNoticeOfDisconnection))))
}

// handle answers a request; false closes the connection.
func (d *directory) handle(conn net.Conn, from string, m message) (bool, error) {
	op := m.op
	switch {
	case op.tag == opUnbindRequest && !op.constructed:
		return false, nil
	case op.tag == opAbandonRequest && !op.constructed:
		// The responses go out at once: nothing to abandon.
		_, err := integer(element{class: classUniversal, tag: tagInteger, value: op.value}, tagInteger)
		return err == nil, err
	case op.tag == opBindRequest && op.constructed:
		return true, d.bind(conn, from, m)
	case op.tag == opSearchRequest && op.constructed:
		return true, d.search(conn, from, m)
	case op.tag == opExtendedRequest && op.constructed:
		return true, d.extended(conn, from, m)
	case op.tag == opDelRequest && !op.constructed, writeOps[op.tag] != "" && op.tag != opDelRequest && op.constructed:
		return true, d.refuseWrite(conn, from, m)
	}
	return false, malformed("protocolOp %d is not a request", op.tag)
}

func (d *directory) bind(conn net.Conn, from string, m message) error {
	parts, err := elements(m.op.value)
	if err != nil {
		return err
	}
	if len(parts) != 3 {
		return malformed("BindRequest of %d elements", len(parts))
	}
	version, err := integer(parts[0], tagInteger)
	if err != nil {
		return err
	}
	if version < 1 || version > 127 {
		return malformed("version %d", version)
	}
	name, err := octets(parts[1], classUniversal, tagOctetString)
	if err != nil {
		return err
	}
	auth := parts[2]
	if auth.class != classContext {
		return malformed("authentication of class %d", auth.class)
	}
	if auth.tag == 0 && auth.constructed {
		return malformed("constructed OCTET STRING")
	}
	code, diagnostic := resultSuccess, ""
	switch {
	case m.critical != "":
		code, diagnostic = resultUnavailableCriticalExtension, "critical control "+m.critical
	case version != 3:
		// cl. 4.2.
		code, diagnostic = resultProtocolError, "only LDAPv3"
	case auth.tag != 0:
		code, diagnostic = resultAuthMethodNotSupported, "only the anonymous simple bind"
	case len(name) == 0 && len(auth.value) == 0:
		// The anonymous bind (RFC 4513 cl. 5.1.1).
	case len(auth.value) == 0:
		// RFC 4513 cl. 5.1.2.
		code, diagnostic = resultUnwillingToPerform, "unauthenticated bind"
	default:
		code, diagnostic = resultInvalidCredentials, "the directory has no users"
	}
	if code == resultSuccess {
		d.log.printf("debug", "LDAP bind from %s: anonymous", from)
	} else {
		d.log.warnf("LDAP bind from %s as %q: %s (%d)", from, name, resultNames[code], code)
	}
	return d.respond(conn, m.id, opBindResponse, code, "", diagnostic)
}

// searchRequest is a SearchRequest (RFC 4511 cl. 4.5.1).
type searchRequest struct {
	base      string
	scope     int64
	typesOnly bool
	filter    filter
	attrs     []string
}

func parseSearch(value []byte) (searchRequest, error) {
	var s searchRequest
	parts, err := elements(value)
	if err != nil {
		return s, err
	}
	if len(parts) != 8 {
		return s, malformed("SearchRequest of %d elements", len(parts))
	}
	base, err := octets(parts[0], classUniversal, tagOctetString)
	if err != nil {
		return s, err
	}
	s.base = string(base)
	if s.scope, err = integer(parts[1], tagEnumerated); err != nil {
		return s, err
	}
	// derefAliases, sizeLimit and timeLimit: read, without effect: the
	// search finds at most one entry, at once, and there are no aliases.
	limits := make([]int64, 3)
	for i, tag := range []int{tagEnumerated, tagInteger, tagInteger} {
		if limits[i], err = integer(parts[2+i], tag); err != nil {
			return s, err
		}
	}
	if s.scope < 0 || limits[0] < 0 || limits[1] < 0 || limits[2] < 0 {
		return s, malformed("negative scope, derefAliases or limit")
	}
	if s.typesOnly, err = boolean(parts[5]); err != nil {
		return s, err
	}
	if s.filter, err = parseFilter(parts[6]); err != nil {
		return s, err
	}
	if !parts[7].is(classUniversal, true, tagSequence) {
		return s, malformed("attributes not a SEQUENCE")
	}
	list, err := elements(parts[7].value)
	if err != nil {
		return s, err
	}
	for _, item := range list {
		name, err := octets(item, classUniversal, tagOctetString)
		if err != nil {
			return s, err
		}
		s.attrs = append(s.attrs, string(name))
	}
	return s, nil
}

func (d *directory) search(conn net.Conn, from string, m message) error {
	s, err := parseSearch(m.op.value)
	if err != nil {
		return err
	}
	code, matched, diagnostic := resultSuccess, "", ""
	var found []*dirEntry
	switch {
	case m.critical != "":
		code, diagnostic = resultUnavailableCriticalExtension, "critical control "+m.critical
	case s.scope > scopeWholeSubtree:
		code, diagnostic = resultProtocolError, "unknown scope"
	case s.base == "":
		if s.scope == scopeBaseObject {
			found = []*dirEntry{d.rootDSE()}
		} else {
			code = resultNoSuchObject
		}
	default:
		dn, err := parseDN(s.base)
		if err != nil {
			code, diagnostic = resultInvalidDNSyntax, err.Error()
			break
		}
		code = resultNoSuchObject
		for _, c := range d.cas {
			switch {
			case len(dn) == len(c.rdn) && under(dn, c.rdn):
				code = resultSuccess
				// The entry has no children.
				if s.scope != scopeSingleLevel {
					found = []*dirEntry{d.entryOf(c)}
				}
			case under(dn, c.rdn):
				matched = c.dn
			}
		}
		if code == resultSuccess {
			matched = ""
		}
	}
	sel := parseSelection(s.attrs)
	n := 0
	for _, e := range found {
		if s.filter.eval(e) != isTrue {
			continue
		}
		if err = d.write(conn, m.id, entryPDU(e, sel, s.typesOnly)); err != nil {
			return err
		}
		n++
	}
	if code == resultSuccess {
		d.log.infof("LDAP search from %s: base %q, scope %s, %d entries", from, s.base, scopeName(s.scope), n)
	} else {
		d.log.warnf("LDAP search from %s: base %q, scope %s: %s (%d)", from, s.base, scopeName(s.scope),
			resultNames[code], code)
	}
	return d.respond(conn, m.id, opSearchResultDone, code, matched, diagnostic)
}

// entryPDU is the SearchResultEntry of an entry, with the attributes of the
// selection, without their values with typesOnly (cl. 4.5.2).
func entryPDU(e *dirEntry, sel selection, typesOnly bool) []byte {
	var attrs [][]byte
	for _, a := range e.attrs {
		if !sel.wants(a) {
			continue
		}
		var values [][]byte
		if !typesOnly {
			for _, v := range a.values {
				values = append(values, berOctets(v))
			}
		}
		attrs = append(attrs, berSequence(berString(a.description()), berSet(values...)))
	}
	return tlv(classApplication, true, opSearchResultEntry, berString(e.dn), berSequence(attrs...))
}

// extended answers an ExtendedRequest (cl. 4.12): the StartTLS of a server
// without TLS, and any other, with protocolError and only the fields of
// LDAPResult (cl. 4.12 and 4.14.1).
func (d *directory) extended(conn net.Conn, from string, m message) error {
	parts, err := elements(m.op.value)
	if err != nil {
		return err
	}
	if len(parts) == 0 || len(parts) > 2 {
		return malformed("ExtendedRequest of %d elements", len(parts))
	}
	oid, err := octets(parts[0], classContext, 0)
	if err != nil {
		return err
	}
	if len(parts) == 2 {
		if _, err = octets(parts[1], classContext, 1); err != nil {
			return err
		}
	}
	code, diagnostic := resultProtocolError, "unknown extended operation"
	switch {
	case m.critical != "":
		code, diagnostic = resultUnavailableCriticalExtension, "critical control "+m.critical
	case string(oid) == oidStartTLS:
		diagnostic = "TLS not supported"
	}
	d.log.warnf("LDAP extended operation %s from %s: %s (%d)", oid, from, resultNames[code], code)
	return d.respond(conn, m.id, opExtendedResponse, code, "", diagnostic)
}

// refuseWrite answers the operations that change the directory, and the
// compare, with unwillingToPerform: the directory is read only.
func (d *directory) refuseWrite(conn net.Conn, from string, m message) error {
	if m.op.constructed {
		if err := wellFormed(m.op.value); err != nil {
			return err
		}
	}
	code, diagnostic := resultUnwillingToPerform, "the directory is read only"
	if m.critical != "" {
		code, diagnostic = resultUnavailableCriticalExtension, "critical control "+m.critical
	}
	d.log.warnf("LDAP %s from %s: %s (%d)", writeOps[m.op.tag], from, resultNames[code], code)
	return d.respond(conn, m.id, m.op.tag+1, code, "", diagnostic)
}
