package tsubasa

import (
	"crypto/subtle"
	"strings"
	"sync"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"google.golang.org/protobuf/proto"
)

// MemoryAccount is an in-memory representation of a Tsubasa user account.
type MemoryAccount struct {
	Password string
}

// Equals implements protocol.Account.
func (a *MemoryAccount) Equals(another protocol.Account) bool {
	if b, ok := another.(*MemoryAccount); ok {
		return subtle.ConstantTimeCompare([]byte(a.Password), []byte(b.Password)) == 1
	}
	return false
}

// ToProto implements protocol.Account.
func (a *MemoryAccount) ToProto() proto.Message {
	return &Account{Password: a.Password}
}

// AsAccount implements protocol.AsAccount.
func (a *Account) AsAccount() (protocol.Account, error) {
	pw := strings.TrimSpace(a.Password)
	if pw == "" {
		return nil, errors.New("tsubasa: empty user password")
	}
	return &MemoryAccount{Password: pw}, nil
}

// pskCache avoids repeating Argon2id (~30ms per key) on hot reloads and
// repeated AddUser / RemoveUser operations for already-seen passwords.
var pskCache sync.Map // map[string][]byte

func derivePSKCached(password string) []byte {
	if v, ok := pskCache.Load(password); ok {
		src := v.([]byte)
		out := make([]byte, len(src))
		copy(out, src)
		return out
	}
	psk := crypto.DerivePSK(password)
	stored := make([]byte, len(psk))
	copy(stored, psk)
	pskCache.Store(password, stored)
	return psk
}
