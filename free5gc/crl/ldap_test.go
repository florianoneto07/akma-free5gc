package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	sbaDN = "CN=SBA test CA,O=5gc.mnc093.mcc208.3gppnetwork.org,C=FR"
	ccfDN = "CN=CAPIF core function test CA,O=AKMA test"
)

// dirLab has the two CAs of the lab, with their subjects and their CRLs, and
// the directory that serves them on the loopback.
type dirLab struct {
	dir            string
	sba, ccf       *testCA
	sbaCRL, ccfCRL []byte
	log            testLog
	d              *directory
	addr           string
}

// newDirLab makes the lab; setup changes the directory before it serves.
func newDirLab(t *testing.T, setup func(*dirLab)) *dirLab {
	t.Helper()
	dir := t.TempDir()
	l := &dirLab{dir: dir, log: newTestLog()}
	l.sba = newTestCASubject(t, dir, "sba-ca", pkix.Name{Country: []string{"FR"},
		Organization: []string{"5gc.mnc093.mcc208.3gppnetwork.org"}, CommonName: "SBA test CA"})
	l.ccf = newTestCASubject(t, dir, "ccf-ca", pkix.Name{Organization: []string{"AKMA test"},
		CommonName: "CAPIF core function test CA"})
	now := time.Now()
	l.sbaCRL = l.sba.crl(t, nil, now.Add(-time.Minute), now.Add(7*24*time.Hour), entry(2, now.Add(-time.Hour), 1))
	l.sba.writeCRL(t, l.sbaCRL)
	l.ccfCRL = l.ccf.crl(t, nil, now.Add(-time.Minute), now.Add(time.Hour))
	l.ccf.writeCRL(t, l.ccfCRL)
	r, err := newResponder(dir, []caConfig{l.sba.config(), l.ccf.config()}, l.log.logger)
	if err != nil {
		t.Fatal(err)
	}
	if l.d, err = newDirectory(r.cas, l.log.logger); err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(l)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.addr = ln.Addr().String()
	go l.d.serve(ln)
	t.Cleanup(l.d.close)
	return l
}

// The requests, with lengths in the minimal form or, with long, in four
// octets.

func berl(id byte, long bool, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	n := len(body)
	out := []byte{id}
	switch {
	case long:
		out = append(out, 0x84, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	case n < 0x10000:
		out = append(out, 0x82, byte(n>>8), byte(n))
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	return append(out, body...)
}

func ber(id byte, parts ...[]byte) []byte { return berl(id, false, parts...) }
func str(s string) []byte                 { return ber(0x04, []byte(s)) }
func num(n byte) []byte                   { return ber(0x02, []byte{n}) }
func enum(n byte) []byte                  { return ber(0x0a, []byte{n}) }

func msg(id byte, op []byte, controls ...[]byte) []byte {
	parts := [][]byte{num(id), op}
	if len(controls) > 0 {
		parts = append(parts, ber(0xa0, controls...))
	}
	return ber(0x30, parts...)
}

func control(oid string, critical bool) []byte {
	if critical {
		return ber(0x30, str(oid), ber(0x01, []byte{0xff}))
	}
	return ber(0x30, str(oid))
}

func bindReq(version byte, name string, auth []byte) []byte {
	return ber(0x60, num(version), str(name), auth)
}

func simple(password string) []byte { return ber(0x80, []byte(password)) }

func searchReq(base string, scope byte, typesOnly bool, filter []byte, attrs ...string) []byte {
	var list [][]byte
	for _, a := range attrs {
		list = append(list, str(a))
	}
	only := byte(0)
	if typesOnly {
		only = 0xff
	}
	return ber(0x63, str(base), enum(scope), enum(0), num(0), num(0), ber(0x01, []byte{only}), filter, ber(0x30, list...))
}

func present(desc string) []byte      { return ber(0x87, []byte(desc)) }
func equal(desc, value string) []byte { return ber(0xa3, str(desc), str(value)) }
func and(filters ...[]byte) []byte    { return ber(0xa0, filters...) }
func or(filters ...[]byte) []byte     { return ber(0xa1, filters...) }
func not(filter []byte) []byte        { return ber(0xa2, filter) }
func substrings(desc, init string) []byte {
	return ber(0xa4, str(desc), ber(0x30, ber(0x80, []byte(init))))
}

var anyObject = present("objectClass")

// ldapClient reads the answers of the directory with encoding/asn1, which
// takes DER only: the minimal lengths of the writer.
type ldapClient struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func (l *dirLab) dial(t *testing.T) *ldapClient {
	t.Helper()
	conn, err := net.Dial("tcp", l.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return &ldapClient{t: t, conn: conn, r: bufio.NewReader(conn)}
}

func (c *ldapClient) send(pdu []byte) {
	c.t.Helper()
	if _, err := c.conn.Write(pdu); err != nil {
		c.t.Fatal(err)
	}
}

// reply is an LDAPMessage of the directory.
type reply struct {
	id int
	op asn1.RawValue
}

func (c *ldapClient) read() (reply, error) {
	var r reply
	head := make([]byte, 2)
	if _, err := io.ReadFull(c.r, head); err != nil {
		return r, err
	}
	n := int(head[1])
	if head[1] >= 0x80 {
		extra := make([]byte, head[1]&0x7f)
		if _, err := io.ReadFull(c.r, extra); err != nil {
			return r, err
		}
		head, n = append(head, extra...), 0
		for _, b := range extra {
			n = n<<8 | int(b)
		}
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c.r, body); err != nil {
		return r, err
	}
	var m asn1.RawValue
	rest, err := asn1.Unmarshal(append(head, body...), &m)
	if err != nil || len(rest) > 0 || m.Class != asn1.ClassUniversal || m.Tag != asn1.TagSequence {
		return r, fmt.Errorf("LDAPMessage not DER: %v", err)
	}
	if rest, err = asn1.Unmarshal(m.Bytes, &r.id); err != nil {
		return r, err
	}
	if rest, err = asn1.Unmarshal(rest, &r.op); err != nil || len(rest) > 0 || r.op.Class != asn1.ClassApplication {
		return r, fmt.Errorf("protocolOp not DER or with controls: %v", err)
	}
	return r, nil
}

func (c *ldapClient) reply() reply {
	c.t.Helper()
	r, err := c.read()
	if err != nil {
		c.t.Fatal(err)
	}
	return r
}

// ldapResult is an LDAPResult, with the responseName of an ExtendedResponse.
type ldapResult struct {
	tag, code           int
	matched, diagnostic string
	name                string
}

func (r reply) result(t *testing.T) ldapResult {
	t.Helper()
	var code asn1.Enumerated
	var matched, diagnostic []byte
	rest, err := asn1.Unmarshal(r.op.Bytes, &code)
	if err == nil {
		rest, err = asn1.Unmarshal(rest, &matched)
	}
	if err == nil {
		rest, err = asn1.Unmarshal(rest, &diagnostic)
	}
	if err != nil {
		t.Fatalf("LDAPResult: %v", err)
	}
	res := ldapResult{tag: r.op.Tag, code: int(code), matched: string(matched), diagnostic: string(diagnostic)}
	if len(rest) > 0 {
		var name asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &name); err != nil || name.Class != asn1.ClassContextSpecific || name.Tag != 10 {
			t.Fatalf("responseName: %v", err)
		}
		res.name = string(name.Bytes)
	}
	if len(rest) > 0 {
		t.Fatalf("LDAPResult with %d octets more", len(rest))
	}
	return res
}

// expect reads a response with the tag and the code given.
func (c *ldapClient) expect(tag, code int) ldapResult {
	c.t.Helper()
	r := c.reply()
	res := r.result(c.t)
	if res.tag != tag || res.code != code {
		c.t.Fatalf("response %d with code %d (%s), want %d with %d", res.tag, res.code, res.diagnostic, tag, code)
	}
	return res
}

type testAttribute struct {
	Type []byte
	Vals [][]byte `asn1:"set"`
}

// value shows a value: as it is, if printable, or by its digest.
func value(v []byte) string {
	for _, b := range v {
		if b < 0x20 || b > 0x7e {
			sum := sha256.Sum256(v)
			return fmt.Sprintf("<%d octets %x>", len(v), sum[:6])
		}
	}
	return string(v)
}

// show is an entry as text: its DN, then each attribute with its values.
func show(dn string, attrs ...string) string {
	return strings.Join(append([]string{"dn: " + dn}, attrs...), " | ")
}

func attr(desc string, values ...[]byte) string {
	shown := make([]string, len(values))
	for i, v := range values {
		shown[i] = value(v)
	}
	return desc + ": " + strings.Join(shown, ", ")
}

func vals(values ...string) [][]byte {
	out := make([][]byte, len(values))
	for i, v := range values {
		out[i] = []byte(v)
	}
	return out
}

// search reads the entries of a search, as text, and its SearchResultDone.
func (c *ldapClient) search() ([]string, ldapResult) {
	c.t.Helper()
	var entries []string
	for {
		r := c.reply()
		if r.op.Tag == opSearchResultDone {
			return entries, r.result(c.t)
		}
		if r.op.Tag != opSearchResultEntry || !r.op.IsCompound {
			c.t.Fatalf("response %d in a search", r.op.Tag)
		}
		var dn []byte
		var attrs []testAttribute
		rest, err := asn1.Unmarshal(r.op.Bytes, &dn)
		if err == nil {
			rest, err = asn1.Unmarshal(rest, &attrs)
		}
		if err != nil || len(rest) > 0 {
			c.t.Fatalf("SearchResultEntry: %v", err)
		}
		shown := []string{}
		for _, a := range attrs {
			shown = append(shown, attr(string(a.Type), a.Vals...))
		}
		entries = append(entries, show(string(dn), shown...))
	}
}

// closed says whether the directory closed the connection.
func (c *ldapClient) closed() bool {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.r.ReadByte()
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || isReset(err)
}

func isReset(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && strings.Contains(op.Err.Error(), "reset")
}

// notice reads the Notice of Disconnection and the end of the connection.
func (c *ldapClient) notice() {
	c.t.Helper()
	r := c.reply()
	res := r.result(c.t)
	if r.id != 0 || res.tag != opExtendedResponse || res.code != resultProtocolError || res.name != oidNoticeOfDisconnection {
		c.t.Fatalf("not the Notice of Disconnection: id %d, %+v", r.id, res)
	}
	if !c.closed() {
		c.t.Fatal("connection not closed after the notice")
	}
}

func (l *dirLab) sbaEntry(attrs ...string) string { return show(sbaDN, attrs...) }

func (l *dirLab) sbaAll() string {
	return show(sbaDN, attr("objectClass", vals("top", "cRLDistributionPoint", "pkiCA")...),
		attr("cn", vals("SBA test CA")...), attr("certificateRevocationList;binary", l.sbaCRL))
}

func (l *dirLab) ccfAll() string {
	return show(ccfDN, attr("objectClass", vals("top", "cRLDistributionPoint", "pkiCA")...),
		attr("cn", vals("CAPIF core function test CA")...), attr("certificateRevocationList;binary", l.ccfCRL))
}

func readVector(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var pdus [][]byte
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pdu, err := hex.DecodeString(line)
		if err != nil {
			t.Fatal(err)
		}
		pdus = append(pdus, pdu)
	}
	return pdus
}

// TestDirectoryVectors replays the requests of the OpenLDAP 2.6.10 tools,
// recorded once in testdata/ldapsearch, one connection each; each step is
// the answer to one request, and the client stops where its steps end.
func TestDirectoryVectors(t *testing.T) {
	l := newDirLab(t, nil)
	type step func(c *ldapClient)
	anonymous := func(c *ldapClient) { c.expect(opBindResponse, resultSuccess) }
	unbind := func(c *ldapClient) {
		if !c.closed() {
			c.t.Error("connection open after the unbind")
		}
	}
	search := func(code int, want ...string) step {
		return func(c *ldapClient) {
			got, res := c.search()
			if res.code != code {
				c.t.Errorf("search: code %d (%s), want %d", res.code, res.diagnostic, code)
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				c.t.Errorf("search: entries\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		}
	}
	result := func(tag, code int) step { return func(c *ldapClient) { c.expect(tag, code) } }
	crl := attr("certificateRevocationList;binary", l.sbaCRL)
	cases := map[string][]step{
		// LD01.
		"ld01-sba": {anonymous, search(resultSuccess, l.sbaEntry(crl)), unbind},
		"ld01-ccf": {anonymous, search(resultSuccess, show(ccfDN, attr("certificateRevocationList;binary", l.ccfCRL))), unbind},
		// LD02.
		"all":     {anonymous, search(resultSuccess, l.sbaAll()), unbind},
		"none":    {anonymous, search(resultSuccess, l.sbaEntry()), unbind},
		"types":   {anonymous, search(resultSuccess, l.sbaEntry("objectClass: ", "cn: ", "certificateRevocationList;binary: ")), unbind},
		"rootdse": {anonymous, search(resultSuccess, show("", "supportedLDAPVersion: 3", "namingContexts: "+sbaDN+", "+ccfDN)), unbind},
		// LD03.
		"nosuch":          {anonymous, search(resultNoSuchObject), unbind},
		"add":             {anonymous, result(opAddRequest+1, resultUnwillingToPerform), unbind},
		"starttls":        {result(opExtendedResponse, resultProtocolError), unbind},
		"bind-password":   {result(opBindResponse, resultInvalidCredentials)},
		"bind-nopassword": {result(opBindResponse, resultUnwillingToPerform)},
		"whoami":          {anonymous, result(opExtendedResponse, resultProtocolError), unbind},
		// The other rows of the table.
		"subtree":      {anonymous, search(resultSuccess, l.ccfAll()), unbind},
		"onelevel":     {anonymous, search(resultSuccess), unbind},
		"filter":       {anonymous, search(resultSuccess, l.sbaEntry("cn: SBA test CA")), unbind},
		"substrings":   {anonymous, search(resultSuccess), unbind},
		"modify":       {anonymous, result(opModifyRequest+1, resultUnwillingToPerform), unbind},
		"delete":       {anonymous, result(opDelRequest+1, resultUnwillingToPerform), unbind},
		"modrdn":       {anonymous, result(opModifyDNRequest+1, resultUnwillingToPerform), unbind},
		"compare":      {anonymous, result(opCompareRequest+1, resultUnwillingToPerform), unbind},
		"critical":     {anonymous, search(resultUnavailableCriticalExtension), unbind},
		"noncritical":  {anonymous, search(resultSuccess, l.sbaAll()), unbind},
		"crl-nobinary": {anonymous, search(resultSuccess, l.sbaEntry(crl)), unbind},
	}
	files, err := filepath.Glob(filepath.Join("testdata", "ldapsearch", "*.hex"))
	if err != nil || len(files) != len(cases) {
		t.Fatalf("%d vectors for %d cases: %v", len(files), len(cases), err)
	}
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".hex")
		t.Run(name, func(t *testing.T) {
			steps, ok := cases[name]
			if !ok {
				t.Fatal("no case for the vector")
			}
			pdus := readVector(t, file)
			if len(steps) > len(pdus) {
				t.Fatalf("%d steps for %d requests", len(steps), len(pdus))
			}
			c := l.dial(t)
			for i, s := range steps {
				c.send(pdus[i])
				s(c)
			}
		})
	}
}

func TestDirectoryBind(t *testing.T) {
	l := newDirLab(t, nil)
	c := l.dial(t)
	for _, b := range []struct {
		name  string
		req   []byte
		code  int
		after bool // a search after it, anonymous
	}{
		{"anonymous", bindReq(3, "", simple("")), resultSuccess, true},
		{"name without password", bindReq(3, "cn=admin,O=AKMA test", simple("")), resultUnwillingToPerform, true},
		{"name and password", bindReq(3, "cn=admin,O=AKMA test", simple("secret")), resultInvalidCredentials, true},
		{"password without name", bindReq(3, "", simple("secret")), resultInvalidCredentials, false},
		{"SASL", bindReq(3, "", ber(0xa3, str("EXTERNAL"))), resultAuthMethodNotSupported, true},
		{"SASL with credentials", bindReq(3, "", ber(0xa3, str("PLAIN"), str("\x00u\x00p"))), resultAuthMethodNotSupported, false},
		{"version 2", bindReq(2, "", simple("")), resultProtocolError, true},
	} {
		c.send(msg(1, b.req))
		if res := c.expect(opBindResponse, b.code); b.code != resultSuccess && res.diagnostic == "" {
			t.Errorf("%s: no diagnosticMessage", b.name)
		}
		if b.after {
			c.send(msg(2, searchReq(sbaDN, scopeBaseObject, false, anyObject, "cn")))
			if got, res := c.search(); res.code != resultSuccess || len(got) != 1 {
				t.Errorf("%s: then search %d, %d entries", b.name, res.code, len(got))
			}
		}
	}
	// A critical control that the directory does not know.
	c.send(msg(3, bindReq(3, "", simple("")), control("1.2.3.4", true)))
	c.expect(opBindResponse, resultUnavailableCriticalExtension)
	c.send(msg(4, bindReq(3, "", simple("")), control("1.2.3.4", false)))
	c.expect(opBindResponse, resultSuccess)
	// The bind is optional: a session without it searches.
	c2 := l.dial(t)
	c2.send(msg(1, searchReq("", scopeBaseObject, false, anyObject, "+")))
	if got, res := c2.search(); res.code != resultSuccess || len(got) != 1 {
		t.Errorf("search without bind: %d, %d entries", res.code, len(got))
	}
	logs := l.log.String()
	for _, want := range []string{"unwillingToPerform (53)", "invalidCredentials (49)", "authMethodNotSupported (7)",
		"protocolError (2)", "unavailableCriticalExtension (12)"} {
		if !strings.Contains(logs, "level=warning msg=\"LDAP bind from 127.0.0.1:") || !strings.Contains(logs, want) {
			t.Errorf("no warning with %s", want)
		}
	}
}

func TestDirectorySearch(t *testing.T) {
	l := newDirLab(t, nil)
	c := l.dial(t)
	all, ccf := l.sbaAll(), l.ccfAll()
	cn := l.sbaEntry("cn: SBA test CA")
	crl := l.sbaEntry(attr("certificateRevocationList;binary", l.sbaCRL))
	root := show("", "supportedLDAPVersion: 3", "namingContexts: "+sbaDN+", "+ccfDN)
	for _, s := range []struct {
		name      string
		base      string
		scope     byte
		typesOnly bool
		filter    []byte
		attrs     []string
		code      int
		matched   string
		want      []string
	}{
		// The DN, RDN by RDN, without case in the types and the values.
		{"DN", sbaDN, 0, false, anyObject, nil, 0, "", []string{all}},
		{"DN in other case", "cn=sba TEST ca,o=5GC.MNC093.mcc208.3gppnetwork.org,c=fr", 0, false, anyObject, nil, 0, "", []string{all}},
		{"DN with OIDs", "2.5.4.3=SBA test CA,2.5.4.10=5gc.mnc093.mcc208.3gppnetwork.org,2.5.4.6=FR", 0, false, anyObject, []string{"cn"}, 0, "", []string{cn}},
		{"DN with spaces", "CN=SBA test CA , O=5gc.mnc093.mcc208.3gppnetwork.org,  C=FR", 0, false, anyObject, []string{"cn"}, 0, "", []string{cn}},
		{"DN with escapes", `CN=SBA\20test\ CA,O=5gc.mnc093.mcc208.3gppnetwork.org,C=FR`, 0, false, anyObject, []string{"cn"}, 0, "", []string{cn}},
		{"DN in BER", "CN=#0c0b53424120746573742043 41,O=5gc.mnc093.mcc208.3gppnetwork.org,C=FR", 0, false, anyObject, []string{"cn"}, resultInvalidDNSyntax, "", nil},
		{"DN with a BER value", "CN=#0c0b5342412074657374204341,O=5gc.mnc093.mcc208.3gppnetwork.org,C=FR", 0, false, anyObject, []string{"cn"}, 0, "", []string{cn}},
		{"DN of the other CA, subtree", ccfDN, scopeWholeSubtree, false, equal("objectClass", "crldistributionpoint"), nil, 0, "", []string{ccf}},
		{"single level", sbaDN, scopeSingleLevel, false, anyObject, nil, 0, "", nil},
		{"DN that does not exist", "O=AKMA test", 0, false, anyObject, nil, resultNoSuchObject, "", nil},
		{"DN under an entry", "CN=x," + ccfDN, 0, false, anyObject, nil, resultNoSuchObject, ccfDN, nil},
		{"DN of a CA, more RDNs", sbaDN + ",DC=example", 0, false, anyObject, nil, resultNoSuchObject, "", nil},
		{"DN without =", "CN=SBA test CA,O", 0, false, anyObject, nil, resultInvalidDNSyntax, "", nil},
		{"DN with a bad escape", `CN=SBA\zz`, 0, false, anyObject, nil, resultInvalidDNSyntax, "", nil},
		{"DN with a bad type", "1CN=x", 0, false, anyObject, nil, resultInvalidDNSyntax, "", nil},
		{"DN with an unescaped quote", `CN=a"b`, 0, false, anyObject, nil, resultInvalidDNSyntax, "", nil},
		// The root DSE.
		{"root DSE, +", "", 0, false, anyObject, []string{"+"}, 0, "", []string{root}},
		{"root DSE, user attributes", "", 0, false, anyObject, nil, 0, "", []string{show("", "objectClass: top")}},
		{"root DSE, * and +", "", 0, false, anyObject, []string{"*", "+"}, 0, "",
			[]string{show("", "objectClass: top", "supportedLDAPVersion: 3", "namingContexts: "+sbaDN+", "+ccfDN)}},
		{"root DSE, by name", "", 0, false, anyObject, []string{"supportedldapversion"}, 0, "", []string{show("", "supportedLDAPVersion: 3")}},
		{"root DSE, single level", "", scopeSingleLevel, false, anyObject, nil, resultNoSuchObject, "", nil},
		{"root DSE, subtree", "", scopeWholeSubtree, false, anyObject, nil, resultNoSuchObject, "", nil},
		// The filters.
		{"cn without case", sbaDN, 0, false, equal("cn", "sba test ca"), []string{"cn"}, 0, "", []string{cn}},
		{"cn by OID", sbaDN, 0, false, equal("2.5.4.3", "SBA test CA"), []string{"cn"}, 0, "", []string{cn}},
		{"objectClass by OID", sbaDN, 0, false, equal("objectClass", "2.5.6.22"), []string{"cn"}, 0, "", []string{cn}},
		{"objectClass that is not", sbaDN, 0, false, equal("objectClass", "person"), nil, 0, "", nil},
		{"and with Undefined", sbaDN, 0, false, and(anyObject, substrings("cn", "SBA")), nil, 0, "", nil},
		{"or with Undefined and TRUE", sbaDN, 0, false, or(substrings("cn", "SBA"), equal("cn", "SBA test CA")), []string{"cn"}, 0, "", []string{cn}},
		{"not of Undefined", sbaDN, 0, false, not(substrings("cn", "SBA")), nil, 0, "", nil},
		{"not of FALSE", sbaDN, 0, false, not(equal("cn", "x")), []string{"cn"}, 0, "", []string{cn}},
		{"empty and", sbaDN, 0, false, and(), []string{"cn"}, 0, "", []string{cn}},
		{"empty or", sbaDN, 0, false, or(), nil, 0, "", nil},
		{"equality without a rule", sbaDN, 0, false, not(equal("certificateRevocationList", "x")), nil, 0, "", nil},
		{"equality with an option", sbaDN, 0, false, not(equal("cn;lang-en", "x")), nil, 0, "", nil},
		{"present of the CRL", sbaDN, 0, false, present("certificateRevocationList"), []string{"cn"}, 0, "", []string{cn}},
		{"present with ;binary", sbaDN, 0, false, present("certificaterevocationlist;BINARY"), []string{"cn"}, 0, "", []string{cn}},
		{"present of an unknown type", sbaDN, 0, false, not(present("foo")), []string{"cn"}, 0, "", []string{cn}},
		{"greaterOrEqual", sbaDN, 0, false, ber(0xa5, str("cn"), str("A")), nil, 0, "", nil},
		{"extensibleMatch", sbaDN, 0, false, ber(0xa9, ber(0x82, []byte("cn")), ber(0x83, []byte("x"))), nil, 0, "", nil},
		// The attributes.
		{"none", sbaDN, 0, false, anyObject, []string{"1.1"}, 0, "", []string{l.sbaEntry()}},
		{"1.1 with others", sbaDN, 0, false, anyObject, []string{"1.1", "cn"}, 0, "", []string{cn}},
		{"unknown names", sbaDN, 0, false, anyObject, []string{"foo", "CN", "bar;x"}, 0, "", []string{cn}},
		{"cn by OID and twice", sbaDN, 0, false, anyObject, []string{"2.5.4.3", "commonName"}, 0, "", []string{cn}},
		{"the CRL", sbaDN, 0, false, anyObject, []string{"certificateRevocationList"}, 0, "", []string{crl}},
		{"the CRL by OID", sbaDN, 0, false, anyObject, []string{"2.5.4.39;binary"}, 0, "", []string{crl}},
		{"the CRL with another option", sbaDN, 0, false, anyObject, []string{"certificateRevocationList;lang-en"}, 0, "", []string{l.sbaEntry()}},
		{"operational of a CA", sbaDN, 0, false, anyObject, []string{"+"}, 0, "", []string{l.sbaEntry()}},
		{"typesOnly", sbaDN, 0, true, anyObject, nil, 0, "", []string{l.sbaEntry("objectClass: ", "cn: ", "certificateRevocationList;binary: ")}},
		{"scope of another version", sbaDN, 3, false, anyObject, nil, resultProtocolError, "", nil},
	} {
		c.send(msg(5, searchReq(s.base, s.scope, s.typesOnly, s.filter, s.attrs...)))
		got, res := c.search()
		if res.code != s.code || res.matched != s.matched {
			t.Errorf("%s: code %d, matchedDN %q (%s), want %d, %q", s.name, res.code, res.matched, res.diagnostic, s.code, s.matched)
		}
		if strings.Join(got, "\n") != strings.Join(s.want, "\n") {
			t.Errorf("%s: entries\n%s\nwant\n%s", s.name, strings.Join(got, "\n"), strings.Join(s.want, "\n"))
		}
	}
	// The limits of the request have no effect.
	c.send(msg(6, ber(0x63, str(sbaDN), enum(0), enum(3), num(1), num(1), ber(0x01, []byte{0}), anyObject, ber(0x30, str("cn")))))
	if got, res := c.search(); res.code != resultSuccess || len(got) != 1 {
		t.Errorf("limits: %d, %d entries", res.code, len(got))
	}
	// A critical control refuses the search; one not critical is ignored.
	c.send(msg(7, searchReq(sbaDN, 0, false, anyObject), control("1.2.840.113556.1.4.319", true)))
	if got, res := c.search(); res.code != resultUnavailableCriticalExtension || len(got) != 0 {
		t.Errorf("critical control: %d, %d entries", res.code, len(got))
	}
	c.send(msg(8, searchReq(sbaDN, 0, false, anyObject, "cn"), control("1.2.840.113556.1.4.319", false), control("2.16.840.1.113730.3.4.2", false)))
	if got, res := c.search(); res.code != resultSuccess || len(got) != 1 {
		t.Errorf("control not critical: %d, %d entries", res.code, len(got))
	}
	logs := l.log.String()
	if !regexp.MustCompile(`level=info msg="LDAP search from 127\.0\.0\.1:\d+: base \\"` + regexp.QuoteMeta(sbaDN) +
		`\\", scope baseObject, 1 entries"`).MatchString(logs) {
		t.Error("no info log of the search")
	}
	for _, want := range []string{`scope wholeSubtree: noSuchObject (32)`, `invalidDNSyntax (34)`, `scope 3: protocolError (2)`} {
		if !strings.Contains(logs, want) {
			t.Errorf("no warning with %s", want)
		}
	}
}

// TestDirectoryCRL: the entry has the last CRL that passed the checks, as the
// responder; without a valid one, none.
func TestDirectoryCRL(t *testing.T) {
	later := time.Now().Add(2 * time.Hour)
	l := newDirLab(t, nil)
	c := l.dial(t)
	want := func(name string, wantCRL []byte) {
		t.Helper()
		c.send(msg(1, searchReq(sbaDN, 0, false, present("certificateRevocationList"), "certificateRevocationList")))
		got, res := c.search()
		expected := []string{}
		if wantCRL != nil {
			expected = []string{l.sbaEntry(attr("certificateRevocationList;binary", wantCRL))}
		}
		if res.code != resultSuccess || strings.Join(got, "\n") != strings.Join(expected, "\n") {
			t.Errorf("%s: %d, entries %v", name, res.code, got)
		}
	}
	want("first", l.sbaCRL)
	now := time.Now()
	next := l.sba.crl(t, nil, now.Add(-time.Minute), now.Add(7*24*time.Hour), entry(2, now.Add(-time.Hour), 1), entry(9, now, 4))
	l.sba.writeCRL(t, next)
	want("changed", next)
	l.sba.writeCRL(t, next[:len(next)/2])
	want("truncated, the previous one kept", next)
	if l.log.count("CRL of sba-ca not loaded again") != 1 {
		t.Error("no warning of the truncated CRL")
	}

	// After its nextUpdate, the CRL of the CCF is not served.
	l2 := newDirLab(t, func(l *dirLab) { l.d.now = func() time.Time { return later } })
	c2 := l2.dial(t)
	c2.send(msg(1, searchReq(ccfDN, 0, false, anyObject)))
	got, res := c2.search()
	expected := show(ccfDN, attr("objectClass", vals("top", "cRLDistributionPoint", "pkiCA")...), attr("cn", vals("CAPIF core function test CA")...))
	if res.code != resultSuccess || len(got) != 1 || got[0] != expected {
		t.Errorf("expired CRL: %d, %v", res.code, got)
	}
}

func TestDirectoryOperations(t *testing.T) {
	l := newDirLab(t, nil)
	c := l.dial(t)
	// The abandon has no response: the next one is of the search.
	c.send(ber(0x30, num(2), ber(0x50, []byte{1})))
	c.send(msg(3, searchReq("", 0, false, anyObject, "+")))
	if r := c.reply(); r.id != 3 {
		t.Fatalf("response %d to the abandon", r.id)
	}
	if _, res := c.search(); res.code != resultSuccess {
		t.Fatal(res)
	}
	for _, op := range []struct {
		name string
		req  []byte
		tag  int
		code int
	}{
		{"StartTLS", ber(0x77, ber(0x80, []byte(oidStartTLS))), opExtendedResponse, resultProtocolError},
		{"Who am I", ber(0x77, ber(0x80, []byte("1.3.6.1.4.1.4203.1.11.3"))), opExtendedResponse, resultProtocolError},
		{"extended with a value", ber(0x77, ber(0x80, []byte("1.2.3")), ber(0x81, []byte("x"))), opExtendedResponse, resultProtocolError},
		{"modify", ber(0x66, str(sbaDN), ber(0x30)), opModifyRequest + 1, resultUnwillingToPerform},
		{"add", ber(0x68, str("CN=x,O=AKMA test"), ber(0x30)), opAddRequest + 1, resultUnwillingToPerform},
		{"delete", ber(0x4a, []byte(sbaDN)), opDelRequest + 1, resultUnwillingToPerform},
		{"modify DN", ber(0x6c, str(sbaDN), str("CN=x"), ber(0x01, []byte{0xff})), opModifyDNRequest + 1, resultUnwillingToPerform},
		{"compare", ber(0x6e, str(sbaDN), ber(0x30, str("cn"), str("SBA test CA"))), opCompareRequest + 1, resultUnwillingToPerform},
	} {
		c.send(msg(4, op.req))
		if res := c.expect(op.tag, op.code); res.name != "" {
			t.Errorf("%s: responseName %q", op.name, res.name)
		}
	}
	c.send(msg(5, ber(0x66, str(sbaDN), ber(0x30)), control("1.2.3", true)))
	c.expect(opModifyRequest+1, resultUnavailableCriticalExtension)
	// The unbind closes the connection.
	c.send(ber(0x30, num(6), ber(0x42)))
	if !c.closed() {
		t.Error("connection open after the unbind")
	}
	logs := l.log.String()
	for _, want := range []string{"LDAP extended operation " + oidStartTLS + " from 127.0.0.1:", "LDAP add from 127.0.0.1:",
		"LDAP modify DN from", "LDAP compare from", "unwillingToPerform (53)"} {
		if !strings.Contains(logs, want) {
			t.Errorf("no log with %s", want)
		}
	}
}

func TestDirectoryMalformed(t *testing.T) {
	l := newDirLab(t, nil)
	bigOctets := make([]byte, 70000)
	for _, m := range []struct {
		name string
		pdu  []byte
	}{
		{"indefinite length", []byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x42, 0x00, 0x00, 0x00}},
		{"indefinite length inside", ber(0x30, num(1), []byte{0x63, 0x80, 0x00, 0x00})},
		{"over the limit", []byte{0x30, 0x83, 0x01, 0x00, 0x01}},
		{"over the limit, all sent", ber(0x30, num(1), ber(0x63, ber(0x04, bigOctets)))},
		{"length of nine octets", []byte{0x30, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, 5}},
		{"not a SEQUENCE", []byte{0x31, 0x05, 0x02, 0x01, 0x01, 0x42, 0x00}},
		{"messageID zero", ber(0x30, num(0), ber(0x42))},
		{"messageID negative", ber(0x30, ber(0x02, []byte{0xff}), ber(0x42))},
		{"messageID not minimal", ber(0x30, ber(0x02, []byte{0x00, 0x01}), ber(0x42))},
		{"a response", ber(0x30, num(1), ber(0x61, enum(0), str(""), str("")))},
		{"unknown request", ber(0x30, num(1), ber(0x7e, str("x")))},
		{"high tag number", []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x7f, 0x01, 0x00}},
		{"truncated element", []byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x63, 0x05}},
		{"constructed OCTET STRING", ber(0x30, num(1), ber(0x63, ber(0x24, str(sbaDN)), enum(0), enum(0), num(0), num(0),
			ber(0x01, []byte{0}), anyObject, ber(0x30)))},
		{"search of seven elements", ber(0x30, num(1), ber(0x63, str(sbaDN), enum(0), enum(0), num(0), num(0), ber(0x01, []byte{0}), anyObject))},
		{"filter of class universal", ber(0x30, num(1), searchReq(sbaDN, 0, false, str("x")))},
		{"not of two filters", ber(0x30, num(1), searchReq(sbaDN, 0, false, ber(0xa2, anyObject, anyObject)))},
		{"BOOLEAN of two octets", ber(0x30, num(1), ber(0x63, str(sbaDN), enum(0), enum(0), num(0), num(0), ber(0x01, []byte{0, 0}), anyObject, ber(0x30)))},
		{"bind version 128", ber(0x30, num(1), ber(0x60, ber(0x02, []byte{0x00, 0x80}), str(""), simple("")))},
		{"controls not [0]", ber(0x30, num(1), ber(0x42), ber(0x30))},
		{"control without OID", msg(1, ber(0x42), ber(0x30))},
		{"abandon not an INTEGER", ber(0x30, num(1), ber(0x50))},
	} {
		t.Run(m.name, func(t *testing.T) {
			c := l.dial(t)
			// The directory may close before it reads all.
			_, _ = c.conn.Write(m.pdu)
			c.notice()
		})
	}
	if n := l.log.count("closed: protocolError (2)"); n < 20 {
		t.Errorf("%d warnings of disconnection", n)
	}

	// At the limit, the message is read.
	content := func(n int) []byte {
		return append(num(1), searchReq(sbaDN, 0, false, equal("cn", strings.Repeat("x", n)))...)
	}
	// The lengths of the value, of the filter and of the search take two
	// octets more each at this size.
	n := 64<<10 - len(content(0)) - 8
	for len(content(n)) < 64<<10 {
		n++
	}
	if len(content(n)) != 64<<10 {
		t.Fatalf("no message of 64 KiB: %d", len(content(n)))
	}
	c := l.dial(t)
	c.send(ber(0x30, content(n)))
	if got, res := c.search(); res.code != resultSuccess || len(got) != 0 {
		t.Errorf("message of 64 KiB: %d, %d entries", res.code, len(got))
	}
}

// TestDirectoryLengths: the lengths in the long form, minimal or not, and
// the answers in the minimal form, which encoding/asn1 checks.
func TestDirectoryLengths(t *testing.T) {
	l := newDirLab(t, nil)
	c := l.dial(t)
	long := func(id byte, parts ...[]byte) []byte { return berl(id, true, parts...) }
	req := long(0x30, long(0x02, []byte{1}), long(0x63, long(0x04, []byte(sbaDN)), long(0x0a, []byte{0}),
		long(0x0a, []byte{0}), long(0x02, []byte{0}), long(0x02, []byte{0}), long(0x01, []byte{0}),
		berl(0x87, true, []byte("objectClass")), long(0x30, long(0x04, []byte("certificateRevocationList;binary")))))
	c.send(req)
	got, res := c.search()
	if res.code != resultSuccess || len(got) != 1 || got[0] != l.sbaEntry(attr("certificateRevocationList;binary", l.sbaCRL)) {
		t.Errorf("not minimal: %d, %v", res.code, got)
	}
	// Minimal in the long form: an attribute list of more than 127 octets.
	names := []string{"cn"}
	for i := 0; i < 20; i++ {
		names = append(names, fmt.Sprintf("unknownAttribute%02d", i))
	}
	pdu := msg(2, searchReq(sbaDN, 0, false, anyObject, names...))
	if pdu[1] != 0x82 && pdu[1] != 0x81 {
		t.Fatalf("length %x", pdu[1])
	}
	c.send(pdu)
	if got, res := c.search(); res.code != resultSuccess || len(got) != 1 || got[0] != l.sbaEntry("cn: SBA test CA") {
		t.Errorf("minimal long form: %d, %v", res.code, got)
	}
	// The length of an element in two octets, with a leading zero.
	c.send([]byte{0x30, 0x82, 0x00, 0x05, 0x02, 0x01, 0x03, 0x42, 0x00})
	if !c.closed() {
		t.Error("unbind not read")
	}
}

func TestDirectoryLimits(t *testing.T) {
	// The idle connection is closed.
	quick := newDirLab(t, func(l *dirLab) { l.d.idle = 300 * time.Millisecond })
	start := time.Now()
	idle := quick.dial(t)
	idle.send(msg(1, bindReq(3, "", simple(""))))
	idle.expect(opBindResponse, resultSuccess)
	if !idle.closed() {
		t.Fatal("idle connection open")
	}
	if waited := time.Since(start); waited < 250*time.Millisecond || waited > 3*time.Second {
		t.Errorf("idle connection closed after %s", waited)
	}
	// The connections beyond the limit are closed when they arrive.
	l := newDirLab(t, func(l *dirLab) { l.d.maxConns = 2 })
	busy := func() *ldapClient {
		c := l.dial(t)
		c.send(msg(1, bindReq(3, "", simple(""))))
		c.expect(opBindResponse, resultSuccess)
		return c
	}
	a := busy()
	_ = busy()
	extra := l.dial(t)
	if !extra.closed() {
		t.Error("third connection served")
	}
	if l.log.count("closed: more than 2 connections") == 0 {
		t.Error("no warning of the connection closed")
	}
	_ = a.conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c := l.dial(t)
		c.send(msg(1, bindReq(3, "", simple(""))))
		if r, err := c.read(); err == nil && r.op.Tag == opBindResponse {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no connection after one closed")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDirectoryClose(t *testing.T) {
	l := newDirLab(t, nil)
	c := l.dial(t)
	c.send(msg(1, bindReq(3, "", simple(""))))
	c.expect(opBindResponse, resultSuccess)
	l.d.close()
	if !c.closed() {
		t.Error("connection open after close")
	}
	if conn, err := net.DialTimeout("tcp", l.addr, time.Second); err == nil {
		_ = conn.Close()
		t.Error("listener open after close")
	}
}

func TestNewDirectory(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCASubject(t, dir, "o-ca", pkix.Name{Organization: []string{"AKMA test"}})
	now := time.Now()
	ca.writeCRL(t, ca.crl(t, nil, now.Add(-time.Minute), now.Add(time.Hour)))
	log := newTestLog()
	r, err := newResponder(dir, []caConfig{ca.config()}, log.logger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = newDirectory(r.cas, log.logger); err == nil || !strings.Contains(err.Error(), "no CN") {
		t.Errorf("CA without CN: %v", err)
	}
}

// TestDirectoryLdapsearch runs the ldapsearch of OpenLDAP, where there is
// one: the CRL of LD01 and the root DSE of LD02.
func TestDirectoryLdapsearch(t *testing.T) {
	if _, err := exec.LookPath("ldapsearch"); err != nil {
		t.Skip("no ldapsearch")
	}
	l := newDirLab(t, nil)
	tmp := t.TempDir()
	out, err := exec.Command("ldapsearch", "-x", "-LLL", "-H", "ldap://"+l.addr, "-s", "base", "-t", "-T", tmp,
		"-b", sbaDN, "certificateRevocationList;binary").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	files, _ := filepath.Glob(filepath.Join(tmp, "*"))
	if len(files) != 1 || !strings.Contains(string(out), "certificateRevocationList;binary:< file://") {
		t.Fatalf("%d files: %s", len(files), out)
	}
	if got, _ := os.ReadFile(files[0]); !bytes.Equal(got, l.sbaCRL) {
		t.Error("the CRL of ldapsearch is not the one of the file")
	}
	out, err = exec.Command("ldapsearch", "-x", "-LLL", "-H", "ldap://"+l.addr, "-b", "", "-s", "base", "+").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	sort.Strings(lines)
	want := []string{"dn:", "namingContexts: " + ccfDN, "namingContexts: " + sbaDN, "supportedLDAPVersion: 3"}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("root DSE:\n%s", out)
	}
	out, err = exec.Command("ldapsearch", "-x", "-ZZ", "-H", "ldap://"+l.addr, "-s", "base", "-b", sbaDN).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "Protocol error (2)") {
		t.Errorf("StartTLS: %v: %s", err, out)
	}
}

func TestReadConfigLDAP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crlcfg.yaml")
	cas := "  cas:\n    - name: sba-ca\n      certificate: a.pem\n      responder: b.pem\n      responderKey: b.key\n"
	for text, ok := range map[string]bool{
		"  ldapPort: 8389\n" + cas:  true,
		"  ldapPort: 0\n" + cas:     true,
		cas:                         true,
		"  ldapPort: 8389\n":        false,
		"  ldapPort: 8030\n" + cas:  false,
		"  ldapPort: -1\n" + cas:    false,
		"  ldapPort: 65536\n" + cas: false,
	} {
		data := "configuration:\n  bindingIPv4: 127.0.0.1\n  port: 8030\n  directory: cert/crl\n" + text
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readConfig(path); (err == nil) != ok {
			t.Errorf("%q: error %v", text, err)
		}
	}
}
