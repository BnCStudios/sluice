// The certificates for oracle.py, and what Go thinks of them.
//
// usage: oracle-corpus make|verify <dir>
// "make" writes throwaway certificates and corpus.tsv, one case on each line:
// name, host the client asks for, chain file, key file, roots file. "verify"
// prints Go's verdict on every case as a server's and as a client's chain.
package main

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 {
		log.Fatal("usage: oracle-corpus make|verify <dir>")
	}
	switch os.Args[1] {
	case "make":
		(&corpus{dir: os.Args[2]}).make()
	case "verify":
		verify(os.Args[2])
	default:
		log.Fatal("not a command: ", os.Args[1])
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

type identity struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

type change func(*x509.Certificate)

var (
	now    = time.Now().Truncate(time.Second)
	serial int64
)

const host = "www.example.test"

func newKey(kind string) crypto.Signer {
	var key crypto.Signer
	var err error
	switch kind {
	case "p256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		log.Fatal("no such key: ", kind)
	}
	check(err)
	return key
}

// sign issues a certificate; without an issuer it signs itself.
func sign(template *x509.Certificate, issuer *identity, key crypto.Signer, changes []change) *identity {
	serial++
	template.SerialNumber = big.NewInt(serial)
	template.NotBefore = now.Add(-time.Hour)
	template.NotAfter = now.Add(48 * time.Hour)
	for _, c := range changes {
		c(template)
	}
	parent, signer := template, key
	if issuer != nil {
		parent, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	check(err)
	// Go refuses to read some of these leaves, which is one of its verdicts.
	cert, _ := x509.ParseCertificate(der)
	return &identity{cert, der, key}
}

func ca(name string, issuer *identity, changes ...change) *identity {
	return sign(&x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, issuer, newKey("p256"), changes)
}

// leafWith may serve as a server's and as a client's certificate.
func leafWith(kind string, issuer *identity, changes ...change) *identity {
	return sign(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "leaf"},
		DNSNames:              []string{host},
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, issuer, newKey(kind), changes)
}

func leaf(issuer *identity, changes ...change) *identity {
	return leafWith("p256", issuer, changes...)
}

func names(list ...string) change {
	return func(c *x509.Certificate) { c.DNSNames = list }
}

func addresses(list ...string) change {
	return func(c *x509.Certificate) {
		c.DNSNames = nil
		for _, text := range list {
			c.IPAddresses = append(c.IPAddresses, net.ParseIP(text))
		}
	}
}

func subject(name string) change {
	return func(c *x509.Certificate) { c.Subject.CommonName = name }
}

func usage(u x509.KeyUsage) change {
	return func(c *x509.Certificate) { c.KeyUsage = u }
}

func purposes(list ...x509.ExtKeyUsage) change {
	return func(c *x509.Certificate) { c.ExtKeyUsage = list }
}

func expired(c *x509.Certificate) {
	c.NotBefore, c.NotAfter = now.Add(-72*time.Hour), now.Add(-24*time.Hour)
}

func early(c *x509.Certificate) {
	c.NotBefore, c.NotAfter = now.Add(24*time.Hour), now.Add(72*time.Hour)
}

func extension(critical bool, value []byte, arcs ...int) change {
	return func(c *x509.Certificate) {
		c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: arcs, Critical: critical, Value: value})
	}
}

// rawName puts a name in the certificate that Go would refuse to encode.
func rawName(tag int, name string) change {
	value, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: tag, Bytes: []byte(name)}})
	check(err)
	return func(c *x509.Certificate) {
		c.DNSNames = nil
		extension(false, value, 2, 5, 29, 17)(c)
	}
}

func permit(list ...string) change {
	return func(c *x509.Certificate) { c.PermittedDNSDomainsCritical, c.PermittedDNSDomains = true, list }
}

func exclude(list ...string) change {
	return func(c *x509.Certificate) { c.PermittedDNSDomainsCritical, c.ExcludedDNSDomains = true, list }
}

func network(text string) *net.IPNet {
	_, n, err := net.ParseCIDR(text)
	check(err)
	return n
}

func pathLength(n int) change {
	return func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = n, n == 0 }
}

type corpus struct {
	dir   string
	list  strings.Builder
	cases int
}

func (c *corpus) write(name string, blocks ...*pem.Block) {
	var text []byte
	for _, b := range blocks {
		text = append(text, pem.EncodeToMemory(b)...)
	}
	check(os.WriteFile(filepath.Join(c.dir, name), text, 0o600))
}

func (c *corpus) writeChain(name string, chain ...*identity) {
	var blocks []*pem.Block
	for _, link := range chain {
		blocks = append(blocks, &pem.Block{Type: "CERTIFICATE", Bytes: link.der})
	}
	c.write(name, blocks...)
}

func (c *corpus) writeKey(name string, key crypto.Signer) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	check(err)
	c.write(name, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// add writes one case. The first of the chain is the leaf.
func (c *corpus) add(name, asked string, root *identity, chain ...*identity) {
	c.writeChain(name+".chain.pem", chain...)
	c.writeKey(name+".key.pem", chain[0].key)
	c.writeChain(name+".roots.pem", root)
	fmt.Fprintf(&c.list, "%s\t%s\t%[1]s.chain.pem\t%[1]s.key.pem\t%[1]s.roots.pem\n", name, asked)
	c.cases++
}

func (c *corpus) make() {
	check(os.MkdirAll(c.dir, 0o700))
	c.fixtures()

	root := ca("root", nil)
	middle := ca("middle", root)
	c.add("good", host, root, leaf(root))
	c.add("good-intermediate", host, root, leaf(middle), middle)
	c.add("good-rsa", host, root, leafWith("rsa", root))
	c.add("good-p384", host, root, leafWith("p384", root))
	c.add("ed25519", host, root, leafWith("ed25519", root))

	for _, n := range []struct {
		name, asked string
		change      change
	}{
		{"name-other", host, names("other.example.test")},
		{"name-second", host, names("other.example.test", host)},
		{"name-upper-case", host, names("WWW.Example.TEST")},
		{"name-asked-in-upper-case", "WWW.EXAMPLE.TEST", names(host)},
		{"name-parent", host, names("example.test")},
		{"name-child", "example.test", names(host)},
		{"name-prefix", host, names("www.example.test.other.test")},
		{"name-final-dot", host, rawName(2, host+".")},
		{"name-with-nul", host, rawName(2, host+"\x00.other.test")},
		{"name-with-space", host, rawName(2, host+" ")},
		{"name-empty", host, rawName(2, "")},
		{"name-in-email-only", host, rawName(1, "a@"+host)},
		{"name-in-uri-only", host, rawName(6, "https://"+host+"/")},
		{"name-in-subject-only", host, func(c *x509.Certificate) { c.DNSNames, c.Subject.CommonName = nil, host }},
		{"name-in-subject-beside-another", host, func(c *x509.Certificate) {
			c.DNSNames, c.Subject.CommonName = []string{"other.example.test"}, host
		}},
		{"name-in-subject-beside-address", host, func(c *x509.Certificate) {
			addresses("192.0.2.1")(c)
			c.Subject.CommonName = host
		}},
		{"address", "192.0.2.1", addresses("192.0.2.1")},
		{"address-other", "192.0.2.1", addresses("192.0.2.2")},
		{"address-v6", "2001:db8::1", addresses("2001:db8::1")},
		{"address-v6-other", "2001:db8::1", addresses("2001:db8::2")},
		{"address-as-name", "192.0.2.1", rawName(2, "192.0.2.1")},
		{"address-in-subject", "192.0.2.1", func(c *x509.Certificate) { c.DNSNames, c.Subject.CommonName = nil, "192.0.2.1" }},
		{"address-for-name", host, addresses("192.0.2.1")},
		{"address-short", "192.0.2.1", rawName(7, "\xc0\x00\x02")},
		{"address-asked-in-brackets", "[2001:db8::1]", addresses("2001:db8::1")},
		{"wildcard", host, names("*.example.test")},
		{"wildcard-two-labels", "a.www.example.test", names("*.example.test")},
		{"wildcard-parent", "example.test", names("*.example.test")},
		{"wildcard-partial-front", host, rawName(2, "w*.example.test")},
		{"wildcard-partial-back", host, rawName(2, "*w.example.test")},
		{"wildcard-partial-middle", host, rawName(2, "w*w.example.test")},
		{"wildcard-second-label", host, rawName(2, "www.*.test")},
		{"wildcard-double", host, rawName(2, "*.*.test")},
		{"wildcard-top-level", "example.test", names("*.test")},
		{"wildcard-alone", "test", rawName(2, "*")},
		{"wildcard-idna-label", "xn--bcher-kva.example.test", names("*.example.test")},
		{"wildcard-idna-partial", "xn--bcher-kva.example.test", rawName(2, "xn--*.example.test")},
		{"wildcard-for-address", "192.0.2.1", rawName(2, "*.0.2.1")},
		{"wildcard-in-subject", host, func(c *x509.Certificate) { c.DNSNames, c.Subject.CommonName = nil, "*.example.test" }},
		{"wildcard-underscore", "a_b.example.test", names("*.example.test")},
	} {
		c.add(n.name, n.asked, root, leaf(root, n.change))
	}

	server, client := x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth
	c.add("purpose-server", host, root, leaf(root, purposes(server)))
	c.add("purpose-client", host, root, leaf(root, purposes(client)))
	c.add("purpose-any", host, root, leaf(root, purposes(x509.ExtKeyUsageAny)))
	c.add("purpose-none", host, root, leaf(root, purposes()))
	c.add("purpose-code-signing", host, root, leaf(root, purposes(x509.ExtKeyUsageCodeSigning)))
	for _, p := range []struct {
		name    string
		purpose x509.ExtKeyUsage
	}{{"server", server}, {"client", client}, {"any", x509.ExtKeyUsageAny}} {
		limited := ca("limited "+p.name, root, purposes(p.purpose))
		c.add("purpose-intermediate-"+p.name, host, root, leaf(limited), limited)
	}

	c.add("usage-absent", host, root, leaf(root, usage(0)))
	c.add("usage-encipherment-rsa", host, root, leafWith("rsa", root, usage(x509.KeyUsageKeyEncipherment)))
	c.add("usage-agreement", host, root, leaf(root, usage(x509.KeyUsageKeyAgreement)))
	c.add("usage-signs-certificates-rsa", host, root, leafWith("rsa", root, usage(x509.KeyUsageCertSign)))
	unable := ca("unable", root, usage(x509.KeyUsageCRLSign))
	c.add("usage-intermediate", host, root, leaf(unable), unable)

	c.add("time-expired", host, root, leaf(root, expired))
	c.add("time-early", host, root, leaf(root, early))
	c.add("time-expired-and-other-name", host, root, leaf(root, expired, names("other.example.test")))
	for _, t := range []struct {
		name   string
		change change
	}{{"expired", expired}, {"early", early}} {
		off := ca(t.name+" middle", root, t.change)
		c.add("time-intermediate-"+t.name, host, root, leaf(off), off)
		base := ca(t.name+" root", nil, t.change)
		c.add("time-root-"+t.name, host, base, leaf(base))
	}

	for _, n := range []struct {
		name   string
		limit  change
		change change
		asked  string
	}{
		{"permitted", permit("example.test"), names(host), host},
		{"permitted-itself", permit(host), names(host), host},
		{"permitted-other", permit("other.test"), names(host), host},
		{"permitted-look-alike", permit("ample.test"), names(host), host},
		{"permitted-one-of-two", permit("example.test"), names(host, "www.other.test"), host},
		{"permitted-wildcard", permit("example.test"), names("*.example.test"), host},
		{"permitted-wildcard-above", permit(host), names("*.example.test"), host},
		{"permitted-upper-case", permit("EXAMPLE.test"), names(host), host},
		{"permitted-dot", permit(".example.test"), names(host), host},
		{"permitted-subject-only", permit("other.test"), func(c *x509.Certificate) { c.DNSNames, c.Subject.CommonName = nil, host }, host},
		{"excluded", exclude("example.test"), names(host), host},
		{"excluded-other", exclude("other.test"), names(host), host},
		{"excluded-unasked", exclude("other.test"), names(host, "www.other.test"), host},
		{"excluded-wildcard-below", exclude(host), names("*.example.test"), host},
		{"permitted-address", func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical, c.PermittedIPRanges = true, []*net.IPNet{network("192.0.2.0/24")}
		}, addresses("192.0.2.1"), "192.0.2.1"},
		{"permitted-other-address", func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical, c.PermittedIPRanges = true, []*net.IPNet{network("198.51.100.0/24")}
		}, addresses("192.0.2.1"), "192.0.2.1"},
		{"excluded-address", func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical, c.ExcludedIPRanges = true, []*net.IPNet{network("192.0.2.0/24")}
		}, addresses("192.0.2.1"), "192.0.2.1"},
		{"permitted-address-leaves-names", func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical, c.PermittedIPRanges = true, []*net.IPNet{network("198.51.100.0/24")}
		}, names(host), host},
	} {
		limited := ca("limited "+n.name, root, n.limit)
		c.add("names-"+n.name, n.asked, root, leaf(limited, n.change), limited)
	}
	strict := ca("strict root", nil, permit("other.test"))
	c.add("names-permitted-by-root", host, strict, leaf(strict))

	lower := ca("lower", middle)
	stranger := ca("stranger", nil)
	c.add("chain-missing-intermediate", host, root, leaf(middle))
	c.add("chain-missing-upper", host, root, leaf(lower), lower)
	c.add("chain-missing-lower", host, root, leaf(lower), middle)
	c.add("chain-three", host, root, leaf(lower), lower, middle)
	c.add("chain-swapped", host, root, leaf(lower), middle, lower)
	c.add("chain-with-root", host, root, leaf(middle), middle, root)
	c.add("chain-with-stranger", host, root, leaf(middle), stranger, middle)
	twice := leaf(middle)
	c.add("chain-leaf-twice", host, root, twice, twice, middle)
	c.add("chain-intermediate-trusted", host, middle, leaf(middle), middle)
	c.add("chain-wrong-root", host, stranger, leaf(root))
	c.add("chain-wrong-root-sent", host, stranger, leaf(middle), middle, root)
	double := ca("root", nil)
	c.add("chain-root-of-same-name", host, double, leaf(root))
	c.add("chain-root-of-same-name-without-ids", host, ca("root", nil, func(c *x509.Certificate) { c.SubjectKeyId = []byte("same") }),
		leaf(&identity{&x509.Certificate{RawSubject: root.cert.RawSubject, Subject: root.cert.Subject, PublicKey: root.cert.PublicKey}, nil, root.key}))
	alone := leafWith("p256", nil)
	c.add("self-signed", host, root, alone)
	c.add("self-signed-trusted", host, alone, alone)

	short := ca("short", root, pathLength(0))
	below := ca("below", short)
	c.add("path-length", host, root, leaf(short), short)
	c.add("path-length-exceeded", host, root, leaf(below), below, short)
	fake := leaf(root, usage(x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign), subject("fake"))
	c.add("issuer-is-a-leaf", host, root, leaf(fake), fake)
	plain := ca("plain", root, func(c *x509.Certificate) { c.BasicConstraintsValid, c.IsCA = false, false })
	c.add("issuer-without-constraints", host, root, leaf(plain), plain)
	c.add("leaf-is-a-ca", host, root, leaf(root, func(c *x509.Certificate) { c.IsCA = true }))

	null := []byte{5, 0}
	c.add("unknown-extension", host, root, leaf(root, extension(false, null, 1, 3, 6, 1, 4, 1, 55555, 1)))
	c.add("unknown-critical-extension", host, root, leaf(root, extension(true, null, 1, 3, 6, 1, 4, 1, 55555, 1)))
	odd := ca("odd", root, extension(true, null, 1, 3, 6, 1, 4, 1, 55555, 1))
	c.add("unknown-critical-extension-intermediate", host, root, leaf(odd), odd)
	bent := leaf(root)
	bent.der = append([]byte(nil), bent.der...)
	bent.der[len(bent.der)-1] ^= 1
	c.add("signature-wrong", host, root, bent)

	check(os.WriteFile(filepath.Join(c.dir, "corpus.tsv"), []byte(c.list.String()), 0o600))
	fmt.Printf("%d cases\n", c.cases)
}

// fixtures are the certificates of the other parts of the oracle.
func (c *corpus) fixtures() {
	one, two := ca("ca one", nil), ca("ca two", nil)
	c.writeChain("ca-one.pem", one)
	c.writeChain("ca-two.pem", two)
	c.writeChain("ca-both.pem", one, two)
	for _, f := range []struct {
		name, kind string
		issuer     *identity
	}{
		{"server-one", "p256", one}, {"server-two", "p256", one}, {"server-rsa", "rsa", one}, {"server-p384", "p384", one},
		{"client-one", "p256", one}, {"client-two", "p256", two},
	} {
		id := leafWith(f.kind, f.issuer, subject(f.name), names("one.test", "two.test"))
		c.writeChain(f.name+".chain.pem", id)
		c.writeKey(f.name+".key.pem", id.key)
	}
}

func readChain(path string) (chain []*x509.Certificate, failure error) {
	text, err := os.ReadFile(path)
	check(err)
	for {
		var block *pem.Block
		if block, text = pem.Decode(text); block == nil {
			return chain, nil
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		chain = append(chain, cert)
	}
}

func verify(dir string) {
	file, err := os.Open(filepath.Join(dir, "corpus.tsv"))
	check(err)
	defer file.Close()
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		f := strings.Split(lines.Text(), "\t")
		for _, role := range []string{"server", "client"} {
			err := judge(filepath.Join(dir, f[2]), filepath.Join(dir, f[4]), f[1], role)
			if err == nil {
				fmt.Printf("%s/%s\taccepted\t\n", role, f[0])
			} else {
				fmt.Printf("%s/%s\trefused\t%q\n", role, f[0], err)
			}
		}
	}
	check(lines.Err())
}

func judge(chainPath, rootsPath, asked, role string) error {
	// Go refuses some certificates when it parses them, which is its judgement.
	// A file that cannot be read ends the program instead.
	chain, err := readChain(chainPath)
	if err != nil {
		return err
	}
	trusted, err := readChain(rootsPath)
	check(err)
	options := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool()}
	for _, cert := range trusted {
		options.Roots.AddCert(cert)
	}
	for _, cert := range chain[1:] {
		options.Intermediates.AddCert(cert)
	}
	if role == "server" {
		options.DNSName = asked
		options.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		options.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	_, err = chain[0].Verify(options)
	return err
}
