// Package profile loads niyam.json: what the organisation declares about
// itself (contacts, regulatory category, critical systems), which evidence
// files cannot show.
package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

// POC is the CERT-In point of contact.
type POC struct {
	Name        string `json:"name"`
	Designation string `json:"designation"`
	Email       string `json:"email"`
	Phone       string `json:"phone"`
}

// CriticalSystem is a system that needs an SBOM.
type CriticalSystem struct {
	Name string `json:"name"`
	// SBOM is an optional path (relative to the scan root) of its SBOM.
	SBOM string `json:"sbom,omitempty"`
}

// CSCRF holds SEBI CSCRF settings.
type CSCRF struct {
	// Category: "mii", "qualified", "mid-size", "small-size", "self-certification".
	Category string `json:"category"`
	// LogRetentionDays overrides the retention target for CSCRF controls.
	LogRetentionDays int `json:"logRetentionDays,omitempty"`
}

// Profile is niyam.json.
type Profile struct {
	Organisation     string           `json:"organisation"`
	EntityTypes      []string         `json:"entityTypes"`
	CERTInPOC        POC              `json:"certInPointOfContact"`
	LogRetentionDays int              `json:"logRetentionDays"`
	AllowedRegions   []string         `json:"allowedLogRegions,omitempty"`
	TimeSources      []string         `json:"approvedTimeSources,omitempty"`
	CriticalSystems  []CriticalSystem `json:"criticalSystems,omitempty"`
	CSCRF            *CSCRF           `json:"sebiCscrf,omitempty"`
}

// IndianRegions are cloud regions located in India.
var IndianRegions = []string{
	"ap-south-1", "ap-south-2", // AWS Mumbai, Hyderabad
	"centralindia", "southindia", "westindia", "jioindiawest", "jioindiacentral", // Azure
	"asia-south1", "asia-south2", // GCP Mumbai, Delhi
	"in-mumbai-1", "ap-mumbai-1", "ap-hyderabad-1", // OCI
}

// DefaultTimeSources are NTP servers operated by NIC and NPL. Confirm the
// current host names with NIC/NPL before relying on them.
var DefaultTimeSources = []string{"samay1.nic.in", "samay2.nic.in", "time.nplindia.org", "time.nplindia.in"}

// ValidCategories are the SEBI CSCRF regulated-entity categories.
var ValidCategories = []string{"mii", "qualified", "mid-size", "small-size", "self-certification"}

// Default returns a profile template.
func Default() *Profile {
	return &Profile{
		Organisation:     "Example Fintech Pvt Ltd",
		EntityTypes:      []string{"body-corporate", "service-provider"},
		CERTInPOC:        POC{Name: "", Designation: "", Email: "", Phone: ""},
		LogRetentionDays: 180,
		CriticalSystems:  []CriticalSystem{{Name: "payments-api", SBOM: "sbom/payments-api.cdx.json"}},
	}
}

// Load reads path. A missing file yields the defaults with a warning-worthy
// empty POC, so a first scan still runs.
func Load(path string) (*Profile, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		p := Default()
		p.Organisation = ""
		p.CriticalSystems = nil
		return p, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Profile
	if err := dec.Decode(&p); err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	if p.LogRetentionDays == 0 {
		p.LogRetentionDays = 180
	}
	if p.LogRetentionDays < 180 {
		return nil, false, fmt.Errorf("%s: logRetentionDays cannot be below CERT-In's 180 days", path)
	}
	if p.CSCRF != nil && !slices.Contains(ValidCategories, p.CSCRF.Category) {
		return nil, false, fmt.Errorf("%s: sebiCscrf.category must be one of %s", path, strings.Join(ValidCategories, ", "))
	}
	return &p, true, nil
}

// Regions returns the allowed log regions.
func (p *Profile) Regions() []string {
	return append(append([]string{}, IndianRegions...), p.AllowedRegions...)
}

// Sources returns approved NTP sources.
func (p *Profile) Sources() []string {
	return append(append([]string{}, DefaultTimeSources...), p.TimeSources...)
}

// CSCRFRetention is the retention target for CSCRF controls.
func (p *Profile) CSCRFRetention() int {
	if p.CSCRF != nil && p.CSCRF.LogRetentionDays > p.LogRetentionDays {
		return p.CSCRF.LogRetentionDays
	}
	return p.LogRetentionDays
}
