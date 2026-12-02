package models

import (
	"strings"
	"time"
)

type Pegawai struct {
	ID            string     `json:"id"`
	AppUserID     string     `json:"appUserId"`
	FullName      string     `json:"fullName"`
	Phone         *string    `json:"phone,omitempty"`
	Jabatan       string     `json:"jabatan,omitempty"`
	Golongan      string     `json:"golongan,omitempty"`
	NIP           *string    `json:"nip,omitempty"`
	NIK           *string    `json:"nik,omitempty"`
	Alamat        *string    `json:"alamat,omitempty"`
	GelarDepan    *string    `json:"gelarDepan,omitempty"`
	GelarBelakang *string    `json:"gelarBelakang,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
	UpdatedAt     time.Time  `json:"updatedAt"`
	DeletedAt     *time.Time `json:"-"`
}

// MissingProfileFields returns the list of required pegawai fields that are still empty.
func (p *Pegawai) MissingProfileFields() []string {
	if p == nil {
		return []string{"full_name", "phone", "golongan", "nip_or_nik"}
	}
	var missing []string
	if strings.TrimSpace(p.FullName) == "" {
		missing = append(missing, "full_name")
	}
	if p.Phone == nil || strings.TrimSpace(*p.Phone) == "" {
		missing = append(missing, "phone")
	}
	if strings.TrimSpace(p.Golongan) == "" {
		missing = append(missing, "golongan")
	}
	hasNIP := p.NIP != nil && strings.TrimSpace(*p.NIP) != ""
	hasNIK := p.NIK != nil && strings.TrimSpace(*p.NIK) != ""
	if !hasNIP && !hasNIK {
		missing = append(missing, "nip_or_nik")
	}
	return missing
}

// IsProfileComplete reports whether all core pegawai fields are populated.
func (p *Pegawai) IsProfileComplete() bool {
	return len(p.MissingProfileFields()) == 0
}
