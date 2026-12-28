// A TLS echo server and client on Go's crypto/tls for interop.py.
//
// usage: gopeer server|client [flags]
// The server prints its port and echoes; the client sends -n bytes, checks
// the echo and, with -resume, does it again on a resumed connection.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"reflect"
	"strings"
)

var groups = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768,
	"X25519":         tls.X25519,
	"P-256":          tls.CurveP256,
	"P-384":          tls.CurveP384,
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal("usage: gopeer server|client [flags]")
	}
	f := flag.NewFlagSet("gopeer", flag.ExitOnError)
	addr := f.String("addr", "127.0.0.1:0", "")
	version := f.Int("version", 13, "12 or 13")
	cert := f.String("cert", "", "")
	key := f.String("key", "", "")
	ca := f.String("ca", "", "")
	require := f.Bool("require-cert", false, "")
	group := f.String("groups", "", "")
	suite := f.String("suite", "", "a TLS 1.2 suite by its IANA name")
	protocol := f.String("alpn", "", "")
	size := f.Int("n", 100000, "")
	resume := f.Bool("resume", false, "")
	f.Parse(os.Args[2:])

	pem, err := os.ReadFile(*ca)
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	config := &tls.Config{RootCAs: pool, ClientCAs: pool, ServerName: "localhost"}
	config.MinVersion = uint16(0x0300 + *version - 9)
	config.MaxVersion = config.MinVersion
	if *cert != "" {
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		config.Certificates = []tls.Certificate{pair}
	}
	if *require {
		config.ClientAuth = tls.RequireAndVerifyClientCert
	}
	if *group != "" {
		for _, name := range strings.Split(*group, ":") {
			id, ok := groups[name]
			if !ok {
				log.Fatal("unknown group ", name)
			}
			config.CurvePreferences = append(config.CurvePreferences, id)
		}
	}
	if *suite != "" {
		for _, s := range tls.CipherSuites() {
			if s.Name == *suite {
				config.CipherSuites = []uint16{s.ID}
			}
		}
		if config.CipherSuites == nil {
			log.Fatal("unknown suite ", *suite)
		}
	}
	if *protocol != "" {
		config.NextProtos = []string{*protocol}
	}

	if os.Args[1] == "server" {
		listener, err := net.Listen("tcp", *addr)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("listening on", listener.Addr().(*net.TCPAddr).Port)
		for {
			raw, err := listener.Accept()
			if err != nil {
				log.Fatal(err)
			}
			go func() {
				defer raw.Close()
				conn := tls.Server(raw, config)
				if err := conn.Handshake(); err != nil {
					log.Print("handshake: ", err)
					return
				}
				describe(conn)
				read, write := keys(conn)
				io.Copy(conn, conn)
				compareKeys(conn, read, write)
				conn.Close()
			}()
		}
	}

	config.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	exchange(*addr, config, *size, false)
	if *resume {
		exchange(*addr, config, *size, true)
	}
}

func describe(conn *tls.Conn) {
	s := conn.ConnectionState()
	fmt.Printf("version=%x cipher=%s group=%v resumed=%v alpn=%s peer-certificate=%v\n", s.Version, tls.CipherSuiteName(s.CipherSuite), s.CurveID, s.DidResume, s.NegotiatedProtocol, len(s.PeerCertificates) > 0)
}

// keys returns the traffic secrets. crypto/tls does not tell anyone about a
// KeyUpdate, but only that replaces them after the handshake.
func keys(conn *tls.Conn) (read, write []byte) {
	secret := func(half string) []byte {
		return bytes.Clone(reflect.ValueOf(conn).Elem().FieldByName(half).FieldByName("trafficSecret").Bytes())
	}
	return secret("in"), secret("out")
}

func compareKeys(conn *tls.Conn, read, write []byte) {
	newRead, newWrite := keys(conn)
	fmt.Printf("new keys: read=%v write=%v\n", !bytes.Equal(read, newRead), !bytes.Equal(write, newWrite))
}

func exchange(addr string, config *tls.Config, size int, resumed bool) {
	conn, err := tls.Dial("tcp", addr, config)
	if err != nil {
		log.Fatal(err)
	}
	describe(conn)
	if conn.ConnectionState().DidResume != resumed {
		log.Fatal("resumed: ", !resumed)
	}
	read, write := keys(conn)
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*31 + i>>8)
	}
	go conn.Write(data)
	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got); err != nil {
		log.Fatal("read: ", err)
	}
	// Not before the echo is complete: Go 1.27 loses its read key when a
	// KeyUpdate that asks for an answer arrives after it has closed.
	conn.CloseWrite()
	if rest, err := io.ReadAll(conn); err != nil || len(rest) != 0 {
		log.Fatalf("at the end: %d bytes, %v", len(rest), err)
	}
	if !bytes.Equal(got, data) {
		log.Fatalf("the echo differs, %d bytes", len(got))
	}
	compareKeys(conn, read, write)
	conn.Close()
}
