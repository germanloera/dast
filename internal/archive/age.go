package archive

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

// This is the format of the program age (age-encryption.org/v1) with a
// passphrase, so that a backup can be opened without DAST: age -d FILE.

const (
	ageIntro  = "age-encryption.org/v1\n"
	ageChunk  = 64 << 10
	ageWork   = 18 // 2^18 rounds and 256 MiB, as age itself uses
	ageMost   = 20 // more would let a hostile file use up the memory
	ageHeader = 1024
)

var (
	errPassphrase = errors.New("the passphrase is wrong, or the file is damaged")
	b64           = base64.RawStdEncoding.Strict()
)

func derive(key, salt []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, key, salt, info, 32)
	if err != nil {
		panic(err) // only for impossible lengths
	}
	return k
}

func wrapKey(pass string, salt []byte, work int) (cipher.AEAD, error) {
	k, err := scrypt.Key([]byte(pass), append([]byte("age-encryption.org/v1/scrypt"), salt...), 1<<work, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(k)
}

func ageMAC(fileKey []byte, header string) []byte {
	h := hmac.New(sha256.New, derive(fileKey, nil, "header"))
	h.Write([]byte(header))
	return h.Sum(nil)
}

// chunks encrypts or decrypts the parts of the content. The last one is
// marked, so that a file that was cut is noticed.
type chunks struct {
	aead cipher.AEAD
	n    uint64
}

func (c *chunks) nonce(last bool) []byte {
	b := make([]byte, 12)
	for i := range 8 {
		b[10-i] = byte(c.n >> (8 * i))
	}
	if last {
		b[11] = 1
	}
	c.n++
	return b
}

func encrypt(plain []byte, pass string) ([]byte, error) { return encryptWork(plain, pass, ageWork) }

func encryptWork(plain []byte, pass string, work int) ([]byte, error) {
	random := make([]byte, 16*3)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	fileKey, salt, nonce := random[:16], random[16:32], random[32:]
	w, err := wrapKey(pass, salt, work)
	if err != nil {
		return nil, err
	}
	header := ageIntro + "-> scrypt " + b64.EncodeToString(salt) + " " + strconv.Itoa(work) + "\n" +
		b64.EncodeToString(w.Seal(nil, make([]byte, 12), fileKey, nil)) + "\n---"
	out := bytes.NewBufferString(header + " " + b64.EncodeToString(ageMAC(fileKey, header)) + "\n")
	out.Write(nonce)
	a, err := chacha20poly1305.New(derive(fileKey, nonce, "payload"))
	if err != nil {
		return nil, err
	}
	c := chunks{aead: a}
	for {
		n := min(len(plain), ageChunk)
		last := n == len(plain)
		out.Write(a.Seal(nil, c.nonce(last), plain[:n], nil))
		if plain = plain[n:]; last {
			return out.Bytes(), nil
		}
	}
}

// encrypted tells whether a file looks like one of age.
func encrypted(b []byte) bool { return bytes.HasPrefix(b, []byte(ageIntro)) }

func decrypt(b []byte, pass string) ([]byte, error) {
	i := bytes.Index(b[:min(len(b), ageHeader)], []byte("\n--- "))
	if !encrypted(b) || i < 0 {
		return nil, errors.New("this is not a file of the program age with a passphrase")
	}
	header := string(b[:i+4])
	line, rest, ok := bytes.Cut(b[i+5:], []byte("\n"))
	mac, err := b64.DecodeString(string(line))
	if !ok || err != nil {
		return nil, errPassphrase
	}
	l := strings.Split(strings.TrimPrefix(header, ageIntro), "\n")
	f := strings.Split(l[0], " ")
	if len(l) != 3 || len(f) != 4 || f[0] != "->" || f[1] != "scrypt" {
		return nil, errors.New("this file was encrypted for a key and not with a passphrase. Decrypt it with age first")
	}
	salt, e1 := b64.DecodeString(f[2])
	body, e2 := b64.DecodeString(l[1])
	work, e3 := strconv.Atoi(f[3])
	if errors.Join(e1, e2, e3) != nil || len(salt) != 16 || len(body) != 32 || work < 1 || f[3] != strconv.Itoa(work) {
		return nil, errPassphrase
	}
	if work > ageMost {
		return nil, fmt.Errorf("opening this file would need too much memory (2^%d rounds)", work)
	}
	w, err := wrapKey(pass, salt, work)
	if err != nil {
		return nil, err
	}
	fileKey, err := w.Open(nil, make([]byte, 12), body, nil)
	if err != nil || !hmac.Equal(mac, ageMAC(fileKey, header)) || len(rest) < 16 {
		return nil, errPassphrase
	}
	a, err := chacha20poly1305.New(derive(fileKey, rest[:16], "payload"))
	if err != nil {
		return nil, err
	}
	c := chunks{aead: a}
	rest = rest[16:]
	out := make([]byte, 0, len(rest))
	for first := true; ; first = false {
		n := min(len(rest), ageChunk+a.Overhead())
		last := n == len(rest)
		if out, err = a.Open(out, c.nonce(last), rest[:n], nil); err != nil || last && !first && n == a.Overhead() {
			return nil, errors.New("the file is damaged or was cut")
		}
		if rest = rest[n:]; last {
			return out, nil
		}
	}
}
