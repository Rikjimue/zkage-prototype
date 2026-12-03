// Mock government: issues signed test IDs. It stands in for a passport chip
// or a mobile driver's licence, which carry a government ECDSA P-256
// signature over SHA-256 the same way.
//
// The signed ID is a fixed 52-byte message the v2 circuit can parse:
//
//	0..4    "ZKID"
//	4..8    birthdate, big-endian uint32 yyyymmdd
//	8..20   document number, 12 ASCII bytes
//	20..52  SHA-256 of the holder's name
//
// Like a real government, it issues one document per person: asking again
// with the same name and birthdate returns the same document and signature.
// That keeps the issuer's per-document limit meaningful in the demo.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var b64 = base64.RawURLEncoding

type preview struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	Birthdate string `json:"birthdate"`
	DocNumber string `json:"doc_number"`
	IssuedBy  string `json:"issued_by"`
	IssuedAt  string `json:"issued_at"`
}

type document struct {
	Preview   preview `json:"preview"`
	Message   string  `json:"message"`
	Signature string  `json:"signature"`
}

type registry struct {
	mu   sync.Mutex
	file string
	Docs map[string]document `json:"docs"`
}

func main() {
	port := flag.String("port", "4003", "listen port")
	host := flag.String("host", "", "interface to listen on (empty: all)")
	dataDir := flag.String("data", "data", "directory for the signing key and document registry")
	allowed := flag.String("allow-origin", "http://localhost:4001", "browser origin allowed to call this service (the wallet)")
	flag.Parse()

	priv := loadOrCreateKey(filepath.Join(*dataDir, "mockgov-p256.key"))
	reg := loadRegistry(filepath.Join(*dataDir, "mockgov-registry.json"))
	x, y := pad32(priv.PublicKey.X), pad32(priv.PublicKey.Y)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{
			"issuer": "Mock Government of Testland",
			"alg":    "ES256",
			"x":      b64.EncodeToString(x),
			"y":      b64.EncodeToString(y),
		})
	})
	mux.HandleFunc("POST /mock-id", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name      string `json:"name"`
			Birthdate string `json:"birthdate"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid JSON"})
			return
		}
		name := strings.Join(strings.Fields(req.Name), " ")
		bd, err := time.Parse("2006-01-02", req.Birthdate)
		if name == "" || len(name) > 80 || err != nil || bd.After(time.Now()) || bd.Year() < 1900 {
			writeJSON(w, 400, map[string]string{"error": "name and a past birthdate (YYYY-MM-DD) are required"})
			return
		}
		doc, reissued, err := reg.issue(priv, name, bd)
		if err != nil {
			log.Printf("[mockgov] %v", err)
			writeJSON(w, 500, map[string]string{"error": "could not issue"})
			return
		}
		if reissued {
			log.Printf("[mockgov] returned existing test ID %s", doc.Preview.DocNumber)
		} else {
			log.Printf("[mockgov] issued test ID %s", doc.Preview.DocNumber)
		}
		writeJSON(w, 200, map[string]any{
			"message":   doc.Message,
			"signature": doc.Signature,
			"preview":   doc.Preview,
			"reissued":  reissued,
		})
	})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o == *allowed {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "content-type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		mux.ServeHTTP(w, r)
	})

	log.Printf("[mockgov] listening on %s:%s", orLocalhost(*host), *port)
	log.Fatal(http.ListenAndServe(*host+":"+*port, handler))
}

// issue returns this person's document, creating and signing it on first use.
func (reg *registry) issue(priv *ecdsa.PrivateKey, name string, bd time.Time) (document, bool, error) {
	personKey := sha256.Sum256([]byte(strings.ToLower(name) + "|" + bd.Format("2006-01-02")))
	k := hex.EncodeToString(personKey[:])

	reg.mu.Lock()
	defer reg.mu.Unlock()
	if d, ok := reg.Docs[k]; ok {
		return d, true, nil
	}

	raw := make([]byte, 5)
	rand.Read(raw)
	docNumber := "TL-" + strings.ToUpper(hex.EncodeToString(raw))[:9]

	msg := make([]byte, 52)
	copy(msg[0:4], "ZKID")
	binary.BigEndian.PutUint32(msg[4:8], uint32(bd.Year()*10000+int(bd.Month())*100+bd.Day()))
	copy(msg[8:20], docNumber)
	nameDigest := sha256.Sum256([]byte(name))
	copy(msg[20:52], nameDigest[:])

	sig, err := signLowS(priv, msg)
	if err != nil {
		return document{}, false, err
	}
	d := document{
		Preview: preview{
			Type: "mock-national-id", Name: name, Birthdate: bd.Format("2006-01-02"),
			DocNumber: docNumber, IssuedBy: "Mock Government of Testland",
			IssuedAt: time.Now().UTC().Format(time.RFC3339),
		},
		Message:   b64.EncodeToString(msg),
		Signature: b64.EncodeToString(sig),
	}
	reg.Docs[k] = d
	return d, false, reg.save()
}

// signLowS returns a 64-byte r||s ECDSA signature over SHA-256(msg) with s in
// the lower half of the group order, the form the circuit's verifier accepts.
func signLowS(priv *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, err
	}
	n := priv.Curve.Params().N
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		s = new(big.Int).Sub(n, s)
	}
	return append(pad32(r), pad32(s)...), nil
}

func pad32(v *big.Int) []byte {
	out := make([]byte, 32)
	v.FillBytes(out)
	return out
}

func loadOrCreateKey(path string) *ecdsa.PrivateKey {
	if der, err := os.ReadFile(path); err == nil {
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			log.Fatalf("[mockgov] bad key file %s: %v", path, err)
		}
		return k.(*ecdsa.PrivateKey)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, der, 0o600); err != nil {
		log.Fatal(err)
	}
	return priv
}

func loadRegistry(file string) *registry {
	reg := &registry{file: file, Docs: map[string]document{}}
	if b, err := os.ReadFile(file); err == nil {
		json.Unmarshal(b, reg)
		if reg.Docs == nil {
			reg.Docs = map[string]document{}
		}
	}
	return reg
}

func (reg *registry) save() error {
	b, _ := json.MarshalIndent(reg, "", "  ")
	os.MkdirAll(filepath.Dir(reg.file), 0o700)
	tmp := reg.file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, reg.file)
}

func orLocalhost(h string) string {
	if h == "" {
		return "localhost"
	}
	return h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
