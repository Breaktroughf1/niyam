// Package inputs reads evidence (infrastructure exports, host configuration,
// policy documents, SBOMs) into typed facts. Nothing is fetched over the
// network and no credentials are used: cloud evidence comes from read-only
// CLI exports or Terraform JSON.
package inputs

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Unlimited means a store never expires data.
const Unlimited = -1

// LogStore is anything that keeps logs for some period.
type LogStore struct {
	Kind          string `json:"kind"` // cloudwatch-log-group, azure-log-analytics, gcp-log-bucket, s3-lifecycle, journald, logrotate, loki, elasticsearch-ilm
	Cloud         bool   `json:"cloud"`
	Name          string `json:"name"`
	Region        string `json:"region,omitempty"`
	RetentionDays int    `json:"retentionDays"`  // Unlimited for no expiry
	Note          string `json:"note,omitempty"` // e.g. "size-bound only"
	Source        string `json:"source"`
	Line          int    `json:"line,omitempty"`
}

// Trail is an AWS CloudTrail trail.
type Trail struct {
	Name              string `json:"name"`
	MultiRegion       bool   `json:"multiRegion"`
	LogFileValidation bool   `json:"logFileValidation"`
	Logging           bool   `json:"logging"`
	Source            string `json:"source"`
}

// FlowLog is a VPC flow log.
type FlowLog struct {
	ID     string `json:"id"`
	Source string `json:"source"`
}

// NTPConfig is a host time-sync configuration.
type NTPConfig struct {
	Source  string   `json:"source"`
	Servers []string `json:"servers"`
}

// SecurityTxt is an RFC 9116 security.txt.
type SecurityTxt struct {
	Source   string    `json:"source"`
	Contacts []string  `json:"contacts"`
	Expires  time.Time `json:"expires,omitempty"`
}

// Doc is a policy or runbook document.
type Doc struct {
	Source         string `json:"source"`
	MentionsCERTIn bool   `json:"mentionsCertIn"`
	SixHours       bool   `json:"sixHours"`
	ReportingEmail bool   `json:"reportingEmail"`
}

// SBOM summarises a software bill of materials.
type SBOM struct {
	Source       string `json:"source"`
	Format       string `json:"format"` // CycloneDX, SPDX
	SpecVersion  string `json:"specVersion"`
	Subject      string `json:"subject"`
	Components   int    `json:"components"`
	WithVersion  int    `json:"withVersion"`
	WithPURL     int    `json:"withPurl"`
	HasTimestamp bool   `json:"hasTimestamp"`
}

// Facts is everything read from the evidence.
type Facts struct {
	Files       int           `json:"filesExamined"`
	Recognised  []string      `json:"recognised"`
	LogStores   []LogStore    `json:"logStores"`
	Trails      []Trail       `json:"trails"`
	FlowLogs    []FlowLog     `json:"flowLogs"`
	AWSEvidence bool          `json:"awsEvidence"`
	NTP         []NTPConfig   `json:"ntp"`
	SecurityTxt []SecurityTxt `json:"securityTxt"`
	Docs        []Doc         `json:"documents"`
	SBOMs       []SBOM        `json:"sboms"`
	Warnings    []string      `json:"warnings,omitempty"`
}

func (f *Facts) recognise(path, what string) {
	f.Recognised = append(f.Recognised, fmt.Sprintf("%s (%s)", path, what))
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, ".terraform": true, "vendor": true, ".venv": true}

// MaxFile bounds the size of any single evidence file.
const MaxFile = 64 << 20

// Walk reads every file under the roots.
func Walk(roots []string) (*Facts, error) {
	f := &Facts{}
	for _, root := range roots {
		st, err := os.Stat(root)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			f.file(root)
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				f.Warnings = append(f.Warnings, err.Error())
				return nil
			}
			if d.IsDir() {
				if p != root && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() {
				f.file(p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return f, nil
}

func (f *Facts) file(path string) {
	st, err := os.Stat(path)
	if err != nil || st.Size() > MaxFile {
		return
	}
	name := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(name))
	interesting := ext == ".json" || ext == ".conf" || ext == ".yaml" || ext == ".yml" || ext == ".md" ||
		ext == ".txt" || ext == ".adoc" || strings.Contains(filepath.ToSlash(path), "logrotate.d/") || name == "security.txt"
	if !interesting {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		f.Warnings = append(f.Warnings, err.Error())
		return
	}
	f.Files++
	src := filepath.ToSlash(path)
	switch {
	case ext == ".json":
		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			return
		}
		f.json(src, v)
	case name == "security.txt":
		f.securityTxt(src, string(data))
	case name == "chrony.conf" || name == "ntp.conf" || name == "timesyncd.conf" || strings.HasSuffix(filepath.Dir(src), "chrony.d"):
		f.ntp(src, name, string(data))
	case name == "journald.conf":
		f.journald(src, string(data))
	case name == "logrotate.conf" || strings.Contains(src, "logrotate.d/"):
		f.logrotate(src, string(data))
	case ext == ".yaml" || ext == ".yml":
		f.loki(src, string(data))
	case ext == ".md" || ext == ".txt" || ext == ".adoc":
		f.doc(src, name, string(data))
	}
}

func (f *Facts) json(src string, v any) {
	switch t := v.(type) {
	case map[string]any:
		switch {
		case t["format_version"] != nil && (t["planned_values"] != nil || t["values"] != nil):
			f.terraform(src, t)
		case t["logGroups"] != nil:
			f.awsLogGroups(src, t)
		case t["trailList"] != nil:
			f.awsTrails(src, t)
		case t["FlowLogs"] != nil:
			f.awsFlowLogs(src, t)
		case t["bomFormat"] == "CycloneDX":
			f.cyclonedx(src, t)
		case t["spdxVersion"] != nil:
			f.spdx(src, t)
		default:
			f.ilm(src, t)
		}
	case []any:
		f.cloudList(src, t)
	}
}
