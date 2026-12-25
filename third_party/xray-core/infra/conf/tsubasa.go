package conf

import (
	"fmt"
	"strings"

	"github.com/xtls/xray-core/proxy/tsubasa"
	"google.golang.org/protobuf/proto"
)

type TsubasaUser struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	PSK      string `json:"psk"`
	Level    uint32 `json:"level"`
}

type TsubasaInboundConfig struct {
	Password     string         `json:"password"`
	PSK          string         `json:"psk"`
	Users        []*TsubasaUser `json:"users"`
	Look         string         `json:"look"`
	LookTarget   string         `json:"look_target"`
	LookTargetCC string         `json:"lookTarget"`
	Obfs         *bool          `json:"obfs"`
	ObfsPrefix   string         `json:"obfs_prefix"`
	ObfsPrefixCC string         `json:"obfsPrefix"`
	FEC          *bool          `json:"fec"`
	HARQ         *bool          `json:"harq"`
	Reorder      *bool          `json:"reorder"`
	WindowLo     uint32         `json:"window_lo"`
	WindowHi     uint32         `json:"window_hi"`
	MaxWire      uint32         `json:"max_wire"`
	Policy       string         `json:"policy"`
	MaxRate      int64          `json:"max_rate"`
	IdleSeconds  uint32         `json:"idle_seconds"`
	NoTailRepair bool           `json:"no_tail_repair"`
}

func boolDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func (c *TsubasaInboundConfig) Build() (proto.Message, error) {
	pw := strings.TrimSpace(c.Password)
	if pw == "" {
		pw = strings.TrimSpace(c.PSK)
	}
	var users []*tsubasa.User
	if len(c.Users) > 0 {
		seen := make(map[string]struct{}, len(c.Users))
		for idx, u := range c.Users {
			if u == nil {
				return nil, fmt.Errorf("tsubasa: user at index %d is nil", idx)
			}
			email := strings.TrimSpace(u.Email)
			if email == "" {
				return nil, fmt.Errorf("tsubasa: user at index %d has empty email", idx)
			}
			lower := strings.ToLower(email)
			if _, dup := seen[lower]; dup {
				return nil, fmt.Errorf("tsubasa: duplicate user email %q", email)
			}
			seen[lower] = struct{}{}
			upw := strings.TrimSpace(u.Password)
			if upw == "" {
				upw = strings.TrimSpace(u.PSK)
			}
			if upw == "" {
				return nil, fmt.Errorf("tsubasa: user %q password is required", email)
			}
			users = append(users, &tsubasa.User{
				Email:    email,
				Password: upw,
				Level:    u.Level,
			})
		}
	}
	if pw == "" && len(users) == 0 {
		return nil, fmt.Errorf("tsubasa: password or users must be configured")
	}

	look := strings.ToLower(strings.TrimSpace(c.Look))
	lookTarget := strings.TrimSpace(c.LookTarget)
	if lookTarget == "" {
		lookTarget = strings.TrimSpace(c.LookTargetCC)
	}
	obfsPrefix := strings.ToLower(strings.TrimSpace(c.ObfsPrefix))
	if obfsPrefix == "" {
		obfsPrefix = strings.ToLower(strings.TrimSpace(c.ObfsPrefixCC))
	}
	obfs := boolDefault(c.Obfs, look == "" && obfsPrefix != "" && obfsPrefix != "none")
	if look != "" {
		obfs = false
		obfsPrefix = ""
	}
	fecEnabled := boolDefault(c.FEC, true)
	harqEnabled := boolDefault(c.HARQ, fecEnabled)
	reorderEnabled := boolDefault(c.Reorder, true)

	return &tsubasa.InboundConfig{
		Password:     pw,
		Users:        users,
		Look:         look,
		LookTarget:   lookTarget,
		Obfs:         obfs,
		ObfsPrefix:   obfsPrefix,
		Fec:          fecEnabled,
		Harq:         harqEnabled,
		Reorder:      reorderEnabled,
		WindowLo:     c.WindowLo,
		WindowHi:     c.WindowHi,
		MaxWire:      c.MaxWire,
		Policy:       strings.ToLower(strings.TrimSpace(c.Policy)),
		MaxRate:      c.MaxRate,
		IdleSeconds:  c.IdleSeconds,
		NoTailRepair: c.NoTailRepair,
	}, nil
}

type TsubasaOutboundConfig struct {
	Server       string   `json:"server"`
	Servers      []string `json:"servers"`
	Password     string   `json:"password"`
	PSK          string   `json:"psk"`
	Look         string   `json:"look"`
	LookName     string   `json:"look_name"`
	LookNameCC   string   `json:"lookName"`
	SNI          string   `json:"sni"`
	Obfs         *bool    `json:"obfs"`
	ObfsPrefix   string   `json:"obfs_prefix"`
	ObfsPrefixCC string   `json:"obfsPrefix"`
	FEC          *bool    `json:"fec"`
	HARQ         *bool    `json:"harq"`
	Reorder      *bool    `json:"reorder"`
	Calibrate    *bool    `json:"calibrate"`
	CC           *bool    `json:"cc"`
	Paths        uint32   `json:"paths"`
	HopSeconds   uint32   `json:"hop_seconds"`
	WindowLo     uint32   `json:"window_lo"`
	WindowHi     uint32   `json:"window_hi"`
	MaxWire      uint32   `json:"max_wire"`
	Policy       string   `json:"policy"`
	MaxRate      int64    `json:"max_rate"`
	NoTailRepair bool     `json:"no_tail_repair"`
}

func (c *TsubasaOutboundConfig) Build() (proto.Message, error) {
	pw := strings.TrimSpace(c.Password)
	if pw == "" {
		pw = strings.TrimSpace(c.PSK)
	}
	if pw == "" {
		return nil, fmt.Errorf("tsubasa: outbound password is required")
	}
	if strings.TrimSpace(c.Server) == "" && len(c.Servers) == 0 {
		return nil, fmt.Errorf("tsubasa: outbound server is required")
	}

	look := strings.ToLower(strings.TrimSpace(c.Look))
	lookName := strings.TrimSpace(c.LookName)
	if lookName == "" {
		lookName = strings.TrimSpace(c.LookNameCC)
	}
	if lookName == "" {
		lookName = strings.TrimSpace(c.SNI)
	}
	obfsPrefix := strings.ToLower(strings.TrimSpace(c.ObfsPrefix))
	if obfsPrefix == "" {
		obfsPrefix = strings.ToLower(strings.TrimSpace(c.ObfsPrefixCC))
	}
	obfs := boolDefault(c.Obfs, look == "" && obfsPrefix != "" && obfsPrefix != "none")
	if look != "" {
		obfs = false
		obfsPrefix = ""
	}
	fecEnabled := boolDefault(c.FEC, true)
	harqEnabled := boolDefault(c.HARQ, fecEnabled)
	reorderEnabled := boolDefault(c.Reorder, true)
	calibrateEnabled := boolDefault(c.Calibrate, true)
	ccEnabled := boolDefault(c.CC, true)

	return &tsubasa.OutboundConfig{
		Server:       strings.TrimSpace(c.Server),
		Servers:      c.Servers,
		Password:     pw,
		Look:         look,
		LookName:     lookName,
		Obfs:         obfs,
		ObfsPrefix:   obfsPrefix,
		Fec:          fecEnabled,
		Harq:         harqEnabled,
		Reorder:      reorderEnabled,
		Calibrate:    calibrateEnabled,
		Cc:           ccEnabled,
		Paths:        c.Paths,
		HopSeconds:   c.HopSeconds,
		WindowLo:     c.WindowLo,
		WindowHi:     c.WindowHi,
		MaxWire:      c.MaxWire,
		Policy:       strings.ToLower(strings.TrimSpace(c.Policy)),
		MaxRate:      c.MaxRate,
		NoTailRepair: c.NoTailRepair,
	}, nil
}
