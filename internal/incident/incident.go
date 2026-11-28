// Package incident produces a CERT-In incident report worksheet with the
// 6-hour reporting deadline.
package incident

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Breaktroughf1/niyam/internal/profile"
)

// Window is the CERT-In reporting window.
const Window = 6 * time.Hour

// ReportingEmail is CERT-In's incident reporting address.
const ReportingEmail = "incident@cert-in.org.in"

// IST is Indian Standard Time.
var IST = time.FixedZone("IST", 5*3600+30*60)

// Categories are the incident types in Annexure I of the CERT-In Directions
// of 28 April 2022. Verify against the official annexure.
var Categories = []string{
	"Targeted scanning/probing of critical networks/systems",
	"Compromise of critical systems/information",
	"Unauthorised access of IT systems/data",
	"Defacement of website or intrusion into a website and unauthorised changes",
	"Malicious code attacks (virus, worm, Trojan, bots, spyware, ransomware, cryptominers)",
	"Attack on servers such as database, mail and DNS, and network devices such as routers",
	"Identity theft, spoofing and phishing attacks",
	"Denial of Service (DoS) and Distributed Denial of Service (DDoS) attacks",
	"Attacks on critical infrastructure, SCADA and operational technology systems and wireless networks",
	"Attacks on applications such as e-governance, e-commerce etc.",
	"Data breach",
	"Data leak",
	"Attacks on Internet of Things (IoT) devices and associated systems, networks, software, servers",
	"Attacks or incidents affecting digital payment systems",
	"Attacks through malicious mobile apps",
	"Fake mobile apps",
	"Unauthorised access to social media accounts",
	"Attacks or malicious/suspicious activities affecting cloud computing systems/servers/software/applications",
	"Attacks or malicious/suspicious activities affecting systems/servers/networks/software/applications related to Big Data, blockchain, virtual assets, virtual asset exchanges, custodian wallets, robotics, 3D and 4D printing, additive manufacturing, drones",
	"Attacks or malicious/suspicious activities affecting systems/servers/software/applications related to artificial intelligence and machine learning",
}

// Params describe a new incident.
type Params struct {
	Category int // 1-based index into Categories
	Detected time.Time
	Summary  string
	Now      time.Time
}

// Deadline returns the reporting deadline.
func Deadline(detected time.Time) time.Time { return detected.Add(Window) }

// Write renders the worksheet.
func Write(w io.Writer, p Params, prof *profile.Profile) error {
	if p.Category < 1 || p.Category > len(Categories) {
		return fmt.Errorf("category must be 1-%d (see: niyam incident categories)", len(Categories))
	}
	if p.Detected.IsZero() {
		return fmt.Errorf("detection time is required")
	}
	dl := Deadline(p.Detected)
	left := dl.Sub(p.Now).Round(time.Minute)
	status := fmt.Sprintf("%s remaining", left)
	if left <= 0 {
		status = fmt.Sprintf("**OVERDUE by %s**: report immediately and record the reason for delay", (-left).Round(time.Minute))
	}
	ist := func(t time.Time) string { return t.In(IST).Format("02 Jan 2006, 15:04 IST") }
	pr := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }

	pr("# Cyber incident report worksheet (CERT-In)\n\n")
	pr("| | |\n|---|---|\n")
	pr("| Organisation | %s |\n", orBlank(prof.Organisation))
	pr("| Incident noticed | %s |\n", ist(p.Detected))
	pr("| **Report to CERT-In by** | **%s** (%s) |\n", ist(dl), status)
	pr("| Report to | %s (and the channels in CERT-In's current reporting format) |\n", ReportingEmail)
	pr("| Point of contact | %s |\n", poc(prof))
	if prof.CSCRF != nil {
		pr("| Also report to | SEBI, per CSCRF timelines for your category |\n")
	}
	pr("\n## Category (Annexure I)\n\n")
	for i, c := range Categories {
		mark := " "
		if i+1 == p.Category {
			mark = "x"
		}
		pr("- [%s] %d. %s\n", mark, i+1, c)
	}
	pr("\n## Details to gather\n\n")
	if p.Summary != "" {
		pr("**Summary:** %s\n\n", strings.ReplaceAll(p.Summary, "\n", " "))
	}
	for _, item := range []string{
		"Time of occurrence (if known) and how the incident was detected",
		"Affected systems: hostnames, IP addresses, locations, operating systems and applications",
		"Indicators: suspicious IPs, domains, URLs, file hashes, email headers",
		"Business impact, and whether personal data or payment systems are affected",
		"Containment and remediation steps taken so far",
		"Logs preserved (period and location); logs must cover the 180-day retention window",
		"Third parties involved (cloud provider, vendors, law enforcement)",
	} {
		pr("- [ ] %s\n", item)
	}
	pr("\n## Timeline\n\n| Time (IST) | Event | By |\n|---|---|---|\n| %s | Incident noticed | |\n| | Initial report sent to CERT-In | |\n| | Follow-up information sent | |\n\n", ist(p.Detected))
	pr("> Use the reporting format currently published by CERT-In. This worksheet helps you meet the 6-hour deadline; it does not replace the official form. Under the DPDP Act, personal data breaches may also need notifying to the Data Protection Board and affected individuals.\n")
	return nil
}

func orBlank(s string) string {
	if s == "" {
		return "_______"
	}
	return s
}

func poc(p *profile.Profile) string {
	c := p.CERTInPOC
	if c.Name == "" {
		return "_not designated (set certInPointOfContact in niyam.json)_"
	}
	return fmt.Sprintf("%s, %s (%s, %s)", c.Name, c.Designation, c.Email, c.Phone)
}
