// Command fake-mirror is a local stand-in for a private package registry. It needs a bearer token, so it proves that the
// proxy adds the credential. It also misbehaves on request, for tests. Never use it for anything real.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const (
	hostName = "registry.internal"
	certLife = 365 * 24 * time.Hour
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Println(err)
		os.Exit(1) //nolint:gocritic // nothing to clean up
	}
}

func run(ctx context.Context) error {
	raw, err := os.ReadFile(os.Getenv("MIRROR_CREDENTIAL_FILE"))
	if err != nil {
		return err
	}
	var creds map[string]string
	if err := json.Unmarshal(raw, &creds); err != nil {
		return err
	}
	token := creds["registry-token"]
	if token == "" {
		return errors.New("registry-token is missing")
	}
	cert, err := certificate(os.Getenv("MIRROR_CA_DIR"))
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: ":443", Handler: routes(token), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 60 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}
	probe := &http.Server{Addr: "127.0.0.1:8081", ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	go func() { _ = probe.ListenAndServe() }()
	go func() { <-ctx.Done(); _ = probe.Close(); _ = srv.Close() }()
	log.Println("mirror started")
	if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func routes(token string) http.Handler {
	pkg := pack(map[string]string{
		"package/package.json": `{"name":"tiny-assert","version":"1.0.0","main":"index.js"}`,
		"package/index.js":     "module.exports = (ok, msg) => { if (!ok) throw new Error(msg || 'assertion failed'); };\n",
	})
	sum := sha512.Sum512(pkg)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /tiny-assert", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "tiny-assert", "dist-tags": map[string]string{"latest": "1.0.0"}, "versions": map[string]any{"1.0.0": map[string]any{
			"name": "tiny-assert", "version": "1.0.0", "dist": map[string]string{"tarball": "http://" + hostName + "/tiny-assert/-/tiny-assert-1.0.0.tgz", "integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:])}}}})
	})
	mux.HandleFunc("GET /tiny-assert/-/tiny-assert-1.0.0.tgz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(pkg)
	})
	mux.HandleFunc("GET /test/leak", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "you sent "+r.Header.Get("Authorization"))
	})
	mux.HandleFunc("GET /test/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://outside.example/steal", http.StatusFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "credential required", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func pack(files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"package/package.json", "package/index.js"} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(files[name]))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// certificate makes a new CA at every start and publishes only its public part.
func certificate(dir string) (tls.Certificate, error) {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "local mirror CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(certLife),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano() + 1), Subject: pkix.Name{CommonName: hostName}, DNSNames: []string{hostName, "localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(certLife),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmp := filepath.Join(dir, ".ca.pem")
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil { //nolint:gosec // public
		return tls.Certificate{}, fmt.Errorf("publish CA: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, os.Rename(tmp, filepath.Join(dir, "ca.pem"))
}
