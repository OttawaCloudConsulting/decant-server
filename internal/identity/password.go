// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

// hasher hashes passwords and checks a password against a stored hash. Tests replace
// passwordHasher with one that counts its calls.
type hasher interface {
	hash(password string) string
	check(encoded, password string) bool
}

// argon2id hashes with its own parameters and one lane, into the PHC string format, such as
// $argon2id$v=19$m=19456,t=2,p=1$<salt>$<key>. check reads the parameters from the stored hash.
type argon2id struct {
	memory uint32 // KiB
	passes uint32
}

// passwordHasher has the OWASP minimum for argon2id, which decision 8 of the fifth slice chose.
var passwordHasher = argon2id{memory: 19456, passes: 2}

// dummyHash is a valid-format argon2id PHC string with random salt and key, made once per process
// by New. A sign-in for a name with no password is checked against it so that it runs the same
// argon2id derivation as a stored user hash without allocating the 19 MiB working buffer at
// process start.
var dummyHash = sync.OnceValue(passwordHasher.dummy)

var b64 = base64.RawStdEncoding

func (h argon2id) format(salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=1$%s$%s", argon2.Version, h.memory, h.passes,
		b64.EncodeToString(salt), b64.EncodeToString(key))
}

func (h argon2id) hash(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	key := argon2.IDKey([]byte(password), salt, h.passes, h.memory, 1, 32)
	return h.format(salt, key)
}

func (h argon2id) dummy() string {
	salt := make([]byte, 16)
	key := make([]byte, 32)
	rand.Read(salt)
	rand.Read(key)
	return h.format(salt, key)
}

func (argon2id) check(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false
	}
	var memory, passes uint32
	var lanes uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &passes, &lanes); err != nil || passes < 1 || lanes < 1 {
		return false
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return false
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, passes, memory, lanes, uint32(len(key)))
	return subtle.ConstantTimeCompare(got, key) == 1
}
