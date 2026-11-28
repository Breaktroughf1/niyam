// Package checks evaluates facts against Niyam's checks.
package checks

import (
	"fmt"
	"net/mail"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/BreaktroughF1/niyam/internal/inputs"
	"github.com/BreaktroughF1/niyam/internal/profile"
)

// Status of a result.
type Status string

// Statuses.
const (
	Pass Status = "pass"
	Fail Status = "fail"
	Warn Status = "warn"
)

// Result is one check outcome for one subject.
type Result struct {
	Check    string `json:"check"`
	Status   Status `json:"status"`
	Severity string `json:"severity"` // high, medium, low
	Subject  string `json:"subject"`
	Message  string `json:"message"`
	Source   string `json:"source,omitempty"`
	Line     int    `json:"line,omitempty"`
}

// Check documents a check.
type Check struct {
	ID    string
	Title string
	Fix   string
}

// Catalog lists every check.
var Catalog = map[string]Check{}

func reg(id, title, fix string) string {
	Catalog[id] = Check{ID: id, Title: title, Fix: fix}
	return id
}

// Check IDs.
var (
	LogRetentionCloud = reg("NY-LOG-001", "Cloud log retention meets the target",
		"Set retention to at least the target (CloudWatch: retention_in_days; Azure: retentionInDays; GCP: retention_days), or export to an archive that does.")
	LogRegion = reg("NY-LOG-002", "Logs are stored in India",
		"Keep log stores in an Indian region (e.g. ap-south-1, centralindia, asia-south1), or replicate there.")
	AuditTrail = reg("NY-LOG-003", "Account-wide audit trail with integrity validation",
		"Enable a multi-region CloudTrail with log file validation.")
	FlowLogs = reg("NY-LOG-004", "Network flow logs are captured",
		"Enable VPC flow logs for production VPCs.")
	LogRetentionHost = reg("NY-LOG-006", "Host log retention meets the target",
		"Set journald MaxRetentionSec and logrotate rotate/maxage to cover the target, or ship logs to central storage that does.")
	LogRetentionPlatform = reg("NY-LOG-007", "Log platform retention meets the target",
		"Raise Loki retention_period / Elasticsearch ILM delete min_age to at least the target.")
	TimeSync = reg("NY-NTP-001", "Clocks synchronise to NIC/NPL time sources",
		"Configure NIC or NPL NTP servers (or sources demonstrably traceable to them) in chrony/ntpd/timesyncd.")
	POCDeclared = reg("NY-POC-001", "CERT-In point of contact is designated",
		"Record the designated point of contact (name, designation, email, phone) in niyam.json and inform CERT-In.")
	SecurityTxt = reg("NY-POC-002", "Security contact is published (security.txt)",
		"Publish /.well-known/security.txt with Contact and a future Expires (RFC 9116).")
	IncidentPlan = reg("NY-IR-001", "Incident plan covers 6-hour CERT-In reporting",
		"Document reporting to CERT-In (incident@cert-in.org.in) within 6 hours of noticing an incident, with roles and steps.")
	SBOMPresent = reg("NY-SBOM-001", "SBOMs exist for critical systems",
		"Generate a CycloneDX or SPDX SBOM for each critical system in CI (e.g. syft, cdxgen) and keep it with the release.")
	SBOMQuality = reg("NY-SBOM-002", "SBOMs are complete enough to use",
		"Use CycloneDX ≥ 1.4 or SPDX ≥ 2.2 with a timestamp; ≥ 90% of components need versions and ≥ 80% package URLs.")
	ProfileComplete = reg("NY-PRF-001", "Entity profile is complete",
		"Fill in niyam.json (organisation, entity types, point of contact).")
)

// Run evaluates all checks.
func Run(f *inputs.Facts, p *profile.Profile, now time.Time) []Result {
	var out []Result
	add := func(r Result) { out = append(out, r) }
	target := p.LogRetentionDays
	regions := p.Regions()

	fmtDays := func(d int) string {
		if d == inputs.Unlimited {
			return "no expiry"
		}
		return fmt.Sprintf("%d days", d)
	}

	// Log retention and location.
	for _, s := range f.LogStores {
		ok := s.RetentionDays == inputs.Unlimited || s.RetentionDays >= target
		id, sev := LogRetentionHost, "medium"
		switch {
		case s.Cloud:
			id, sev = LogRetentionCloud, "high"
		case s.Kind == "loki" || s.Kind == "elasticsearch-ilm":
			id = LogRetentionPlatform
		}
		subject := s.Kind + ": " + s.Name
		switch {
		case !ok:
			add(Result{Check: id, Status: Fail, Severity: sev, Subject: subject, Source: s.Source, Line: s.Line,
				Message: fmt.Sprintf("retains logs for %s; target is %d days", fmtDays(s.RetentionDays), target)})
		case s.Note != "" && s.Kind == "journald":
			add(Result{Check: id, Status: Warn, Severity: "low", Subject: subject, Source: s.Source, Line: s.Line, Message: s.Note})
		default:
			add(Result{Check: id, Status: Pass, Subject: subject, Source: s.Source, Line: s.Line, Message: "retention " + fmtDays(s.RetentionDays)})
		}
		if s.Cloud {
			switch {
			case s.Region == "":
				add(Result{Check: LogRegion, Status: Warn, Severity: "low", Subject: subject, Source: s.Source,
					Message: "region could not be determined from the evidence"})
			case slices.Contains(regions, strings.ToLower(s.Region)):
				add(Result{Check: LogRegion, Status: Pass, Subject: subject, Source: s.Source, Message: "stored in " + s.Region})
			default:
				add(Result{Check: LogRegion, Status: Fail, Severity: "high", Subject: subject, Source: s.Source,
					Message: "stored in " + s.Region + ", outside India"})
			}
		}
	}

	// Audit trail and flow logs (AWS).
	if len(f.Trails) > 0 {
		good := ""
		for _, t := range f.Trails {
			if t.MultiRegion && t.LogFileValidation && t.Logging {
				good = t.Name
			}
		}
		if good != "" {
			add(Result{Check: AuditTrail, Status: Pass, Subject: good, Source: f.Trails[0].Source,
				Message: "multi-region trail with log file validation is logging"})
		} else {
			for _, t := range f.Trails {
				var gaps []string
				if !t.MultiRegion {
					gaps = append(gaps, "not multi-region")
				}
				if !t.LogFileValidation {
					gaps = append(gaps, "log file validation off")
				}
				if !t.Logging {
					gaps = append(gaps, "logging stopped")
				}
				add(Result{Check: AuditTrail, Status: Fail, Severity: "high", Subject: t.Name, Source: t.Source,
					Message: strings.Join(gaps, ", ")})
			}
		}
	} else if f.AWSEvidence {
		add(Result{Check: AuditTrail, Status: Warn, Severity: "medium", Subject: "AWS",
			Message: "AWS evidence present but no CloudTrail export or aws_cloudtrail resource found"})
	}
	if f.AWSEvidence {
		if len(f.FlowLogs) > 0 {
			add(Result{Check: FlowLogs, Status: Pass, Subject: "AWS", Source: f.FlowLogs[0].Source,
				Message: fmt.Sprintf("%d flow log(s) configured", len(f.FlowLogs))})
		} else {
			add(Result{Check: FlowLogs, Status: Warn, Severity: "medium", Subject: "AWS",
				Message: "no VPC flow logs found in the AWS evidence"})
		}
	}

	// Time synchronisation.
	sources := p.Sources()
	for _, n := range f.NTP {
		var approved []string
		for _, s := range n.Servers {
			if slices.Contains(sources, strings.ToLower(s)) {
				approved = append(approved, s)
			}
		}
		switch {
		case len(n.Servers) == 0:
			add(Result{Check: TimeSync, Status: Fail, Severity: "medium", Subject: n.Source, Source: n.Source,
				Message: "no time servers configured"})
		case len(approved) > 0:
			add(Result{Check: TimeSync, Status: Pass, Subject: n.Source, Source: n.Source,
				Message: "synchronises with " + strings.Join(approved, ", ")})
		default:
			msg := "time servers " + strings.Join(n.Servers, ", ") + " are not NIC/NPL"
			if slices.Contains(n.Servers, "169.254.169.123") || slices.Contains(n.Servers, "time.aws.com") {
				msg += " (Amazon Time Sync is not traceable to NPL by default)"
			}
			add(Result{Check: TimeSync, Status: Warn, Severity: "medium", Subject: n.Source, Source: n.Source,
				Message: msg + "; document traceability to NIC/NPL or add their servers"})
		}
	}

	// Point of contact.
	poc := p.CERTInPOC
	var missing []string
	for k, v := range map[string]string{"name": poc.Name, "designation": poc.Designation, "email": poc.Email, "phone": poc.Phone} {
		if strings.TrimSpace(v) == "" {
			missing = append(missing, k)
		}
	}
	sort.Strings(missing)
	if _, err := mail.ParseAddress(poc.Email); poc.Email != "" && err != nil {
		missing = append(missing, "valid email")
	}
	if len(missing) == 0 {
		add(Result{Check: POCDeclared, Status: Pass, Subject: poc.Name, Message: poc.Designation + ", " + poc.Email})
	} else {
		add(Result{Check: POCDeclared, Status: Fail, Severity: "high", Subject: "niyam.json",
			Message: "point of contact is missing: " + strings.Join(missing, ", ")})
	}

	if len(f.SecurityTxt) == 0 {
		add(Result{Check: SecurityTxt, Status: Warn, Severity: "low", Subject: "security.txt",
			Message: "no security.txt found in the scanned paths"})
	}
	for _, s := range f.SecurityTxt {
		switch {
		case len(s.Contacts) == 0:
			add(Result{Check: SecurityTxt, Status: Fail, Severity: "medium", Subject: s.Source, Source: s.Source, Message: "no Contact field"})
		case s.Expires.IsZero():
			add(Result{Check: SecurityTxt, Status: Fail, Severity: "low", Subject: s.Source, Source: s.Source, Message: "no valid Expires field (required by RFC 9116)"})
		case now.After(s.Expires):
			add(Result{Check: SecurityTxt, Status: Fail, Severity: "medium", Subject: s.Source, Source: s.Source,
				Message: "expired on " + s.Expires.Format("2006-01-02")})
		default:
			add(Result{Check: SecurityTxt, Status: Pass, Subject: s.Source, Source: s.Source, Message: "contact " + s.Contacts[0]})
		}
	}

	// Incident plan.
	if len(f.Docs) == 0 {
		add(Result{Check: IncidentPlan, Status: Fail, Severity: "high", Subject: "incident response plan",
			Message: "no incident response document found in the scanned paths"})
	}
	best := -1
	for i, d := range f.Docs {
		score := btoi(d.MentionsCERTIn) + btoi(d.SixHours) + btoi(d.ReportingEmail)
		if best < 0 || score > btoi(f.Docs[best].MentionsCERTIn)+btoi(f.Docs[best].SixHours)+btoi(f.Docs[best].ReportingEmail) {
			best = i
		}
	}
	if best >= 0 {
		d := f.Docs[best]
		var gaps []string
		if !d.MentionsCERTIn {
			gaps = append(gaps, "CERT-In")
		}
		if !d.SixHours {
			gaps = append(gaps, "the 6-hour deadline")
		}
		if !d.ReportingEmail {
			gaps = append(gaps, "incident@cert-in.org.in")
		}
		switch {
		case len(gaps) == 0:
			add(Result{Check: IncidentPlan, Status: Pass, Subject: d.Source, Source: d.Source, Message: "covers CERT-In 6-hour reporting"})
		case d.MentionsCERTIn || d.SixHours:
			add(Result{Check: IncidentPlan, Status: Warn, Severity: "medium", Subject: d.Source, Source: d.Source,
				Message: "does not mention " + strings.Join(gaps, ", ")})
		default:
			add(Result{Check: IncidentPlan, Status: Fail, Severity: "high", Subject: d.Source, Source: d.Source,
				Message: "does not mention " + strings.Join(gaps, ", ")})
		}
	}

	// SBOMs.
	for _, cs := range p.CriticalSystems {
		var match *inputs.SBOM
		for i := range f.SBOMs {
			s := &f.SBOMs[i]
			if (cs.SBOM != "" && strings.HasSuffix(s.Source, strings.TrimPrefix(cs.SBOM, "./"))) || strings.EqualFold(s.Subject, cs.Name) {
				match = s
			}
		}
		if match == nil {
			add(Result{Check: SBOMPresent, Status: Fail, Severity: "high", Subject: cs.Name,
				Message: "no SBOM found for this critical system"})
		} else {
			add(Result{Check: SBOMPresent, Status: Pass, Subject: cs.Name, Source: match.Source,
				Message: fmt.Sprintf("%s %s with %d components", match.Format, match.SpecVersion, match.Components)})
		}
	}
	if len(p.CriticalSystems) == 0 && p.CSCRF != nil {
		add(Result{Check: SBOMPresent, Status: Warn, Severity: "medium", Subject: "niyam.json",
			Message: "no criticalSystems declared; SEBI CSCRF expects SBOMs for critical systems"})
	}
	for _, s := range f.SBOMs {
		var gaps []string
		if s.Components == 0 {
			gaps = append(gaps, "no components")
		} else {
			if float64(s.WithVersion) < 0.9*float64(s.Components) {
				gaps = append(gaps, fmt.Sprintf("%d/%d components have versions", s.WithVersion, s.Components))
			}
			if float64(s.WithPURL) < 0.8*float64(s.Components) {
				gaps = append(gaps, fmt.Sprintf("%d/%d components have package URLs", s.WithPURL, s.Components))
			}
		}
		if !s.HasTimestamp {
			gaps = append(gaps, "no timestamp")
		}
		if !specOK(s) {
			gaps = append(gaps, "old spec version "+s.SpecVersion)
		}
		if len(gaps) == 0 {
			add(Result{Check: SBOMQuality, Status: Pass, Subject: s.Source, Source: s.Source, Message: "complete"})
		} else {
			add(Result{Check: SBOMQuality, Status: Fail, Severity: "medium", Subject: s.Source, Source: s.Source, Message: strings.Join(gaps, "; ")})
		}
	}

	// Profile.
	var pgaps []string
	if p.Organisation == "" {
		pgaps = append(pgaps, "organisation")
	}
	if len(p.EntityTypes) == 0 {
		pgaps = append(pgaps, "entityTypes")
	}
	if len(pgaps) > 0 {
		add(Result{Check: ProfileComplete, Status: Fail, Severity: "medium", Subject: "niyam.json", Message: "missing " + strings.Join(pgaps, ", ")})
	} else {
		add(Result{Check: ProfileComplete, Status: Pass, Subject: p.Organisation, Message: strings.Join(p.EntityTypes, ", ")})
	}
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func specOK(s inputs.SBOM) bool {
	var maj, minor int
	_, _ = fmt.Sscanf(s.SpecVersion, "%d.%d", &maj, &minor)
	switch s.Format {
	case "CycloneDX":
		return maj > 1 || (maj == 1 && minor >= 4)
	case "SPDX":
		return maj > 2 || (maj == 2 && minor >= 2)
	}
	return false
}
