// Package pgpkey reads OpenPGP public keys to show who they belong to. It
// does not verify signatures; APT does that.
package pgpkey

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Key is a primary key with its names.
type Key struct {
	Fingerprint string    `json:"fingerprint"`
	Created     time.Time `json:"created"`
	Names       []string  `json:"names"`
}

// Pretty groups the fingerprint for reading aloud.
func (k Key) Pretty() string {
	var parts []string
	for i := 0; i < len(k.Fingerprint); i += 4 {
		parts = append(parts, k.Fingerprint[i:min(i+4, len(k.Fingerprint))])
	}
	return strings.Join(parts, " ")
}

const maxKey = 1 << 20

// Parse accepts a binary or ASCII-armored key ring. It returns the keys and
// the binary form. Files with private keys are refused.
func Parse(b []byte) ([]Key, []byte, error) {
	if len(b) == 0 || len(b) > maxKey {
		return nil, nil, errors.New("the key file is empty or larger than 1 MiB")
	}
	if bytes.Contains(b, []byte("-----BEGIN PGP")) {
		var err error
		if b, err = dearmor(string(b)); err != nil {
			return nil, nil, err
		}
	}
	var keys []Key
	for rest := b; len(rest) > 0; {
		tag, body, next, err := packet(rest)
		if err != nil {
			return nil, nil, err
		}
		rest = next
		switch tag {
		case 5, 7:
			return nil, nil, errors.New("this file contains a private key; a repository needs only the public key")
		case 6:
			k, err := primary(body)
			if err != nil {
				return nil, nil, err
			}
			keys = append(keys, k)
		case 13:
			if len(keys) == 0 {
				return nil, nil, errors.New("not an OpenPGP public key")
			}
			k := &keys[len(keys)-1]
			k.Names = append(k.Names, string(body))
		default:
			if len(keys) == 0 {
				return nil, nil, errors.New("not an OpenPGP public key")
			}
		}
	}
	if len(keys) == 0 {
		return nil, nil, errors.New("not an OpenPGP public key")
	}
	return keys, b, nil
}

func dearmor(s string) ([]byte, error) {
	var out []byte
	s = strings.ReplaceAll(s, "\r\n", "\n")
	for {
		_, rest, ok := strings.Cut(s, "-----BEGIN PGP ")
		if !ok {
			break
		}
		kind, rest, _ := strings.Cut(rest, "-----")
		if kind != "PUBLIC KEY BLOCK" {
			return nil, fmt.Errorf("expected a public key but found %q", strings.ToLower(kind))
		}
		body, rest, ok := strings.Cut(rest, "-----END PGP "+kind+"-----")
		if !ok {
			return nil, errors.New("the key is cut off")
		}
		s = rest
		var data strings.Builder
		header := true
		for _, l := range strings.Split(strings.TrimPrefix(body, "\n"), "\n") {
			l = strings.TrimSpace(l)
			if header {
				if l == "" {
					header = false
					continue
				}
				if strings.Contains(l, ": ") {
					continue
				}
				header = false // no header and no blank line
			}
			if strings.HasPrefix(l, "=") && len(l) == 5 {
				break // optional checksum
			}
			data.WriteString(l)
		}
		b, err := base64.StdEncoding.DecodeString(data.String())
		if err != nil {
			return nil, errors.New("the key is damaged: " + err.Error())
		}
		out = append(out, b...)
	}
	return out, nil
}

var errCut = errors.New("the key is damaged or not an OpenPGP key")

// packet splits off the first packet (RFC 9580, section 4.2).
func packet(b []byte) (tag int, body, rest []byte, err error) {
	if len(b) < 2 || b[0]&0x80 == 0 {
		return 0, nil, nil, errCut
	}
	var n, h int
	if b[0]&0x40 != 0 {
		tag = int(b[0] & 0x3f)
		switch l := int(b[1]); {
		case l < 192:
			n, h = l, 2
		case l < 224:
			if len(b) < 3 {
				return 0, nil, nil, errCut
			}
			n, h = (l-192)<<8+int(b[2])+192, 3
		case l == 255:
			if len(b) < 6 {
				return 0, nil, nil, errCut
			}
			n, h = int(binary.BigEndian.Uint32(b[2:])), 6
		default:
			return 0, nil, nil, errCut // partial lengths are not allowed in keys
		}
	} else {
		tag = int(b[0]>>2) & 0x0f
		switch size := 1 << (b[0] & 3); {
		case size == 8 || len(b) < 1+size:
			return 0, nil, nil, errCut
		default:
			for _, x := range b[1 : 1+size] {
				n = n<<8 | int(x)
			}
			h = 1 + size
		}
	}
	if n < 0 || len(b)-h < n {
		return 0, nil, nil, errCut
	}
	return tag, b[h : h+n], b[h+n:], nil
}

func primary(body []byte) (Key, error) {
	if len(body) < 6 {
		return Key{}, errCut
	}
	k := Key{Created: time.Unix(int64(binary.BigEndian.Uint32(body[1:])), 0).UTC()}
	switch body[0] {
	case 4:
		h := sha1.New() // defined by the version 4 key format
		h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
		h.Write(body)
		k.Fingerprint = strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	case 6:
		h := sha256.New()
		h.Write(binary.BigEndian.AppendUint32([]byte{0x9b}, uint32(len(body))))
		h.Write(body)
		k.Fingerprint = strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	default:
		return k, fmt.Errorf("unsupported key version %d", body[0])
	}
	return k, nil
}
