package checks

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BreaktroughF1/niyam/internal/inputs"
	"github.com/BreaktroughF1/niyam/internal/profile"
)

var now = time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)

func sample(t *testing.T) ([]Result, *inputs.Facts) {
	t.Helper()
	f, err := inputs.Walk([]string{"../../testdata/sample"})
	if err != nil {
		t.Fatal(err)
	}
	p, ok, err := profile.Load("../../testdata/sample/niyam.json")
	if err != nil || !ok {
		t.Fatalf("profile: %v", err)
	}
	return Run(f, p, now), f
}

func find(rs []Result, check, subjectPart string) *Result {
	for i := range rs {
		if rs[i].Check == check && strings.Contains(rs[i].Subject, subjectPart) {
			return &rs[i]
		}
	}
	return nil
}

func TestSampleEstate(t *testing.T) {
	rs, f := sample(t)
	cases := []struct {
		check, subject string
		want           Status
		msg            string
	}{
		{LogRetentionCloud, "aws_cloudwatch_log_group.app", Fail, "30 days"},
		{LogRetentionCloud, "aws_cloudwatch_log_group.audit", Pass, "no expiry"},
		{LogRetentionCloud, "/aws/rds/ledger", Pass, "no expiry"},
		{LogRetentionCloud, "/aws/lambda/kyc", Pass, "365"},
		{LogRetentionCloud, "acme-prod-logs", Fail, "90 days"},
		{LogRetentionCloud, "law-prod", Fail, "30 days"}, // azurerm default
		{LogRetentionCloud, "law-security", Pass, "730"},
		{LogRetentionCloud, "buckets/_Default", Fail, "30 days"},
		{LogRegion, "/aws/lambda/marketing", Fail, "us-east-1"},
		{LogRegion, "google_logging_project_bucket_config.archive", Fail, "us-central1"},
		{LogRegion, "aws_cloudwatch_log_group.app", Pass, "ap-south-1"},
		{LogRegion, "law-prod", Pass, "centralindia"},
		{AuditTrail, "org-trail", Pass, "multi-region"},
		{FlowLogs, "AWS", Warn, "no VPC flow logs"},
		{TimeSync, "chrony.conf", Warn, "Amazon Time Sync"},
		{LogRetentionHost, "systemd-journald", Fail, "30 days"},
		{LogRetentionHost, "global defaults", Fail, "28 days"},
		{LogRetentionHost, "nginx", Pass, "200 days"},
		{LogRetentionHost, "/var/log/app", Fail, "70 days"}, // inherits weekly
		{LogRetentionPlatform, "retention_period", Fail, "31 days"},
		{LogRetentionPlatform, "logs-180", Pass, "200"},
		{POCDeclared, "Priya", Pass, "CISO"},
		{SecurityTxt, "security.txt", Pass, "security@acme"},
		{IncidentPlan, "incident-response.md", Warn, "incident@cert-in.org.in"},
		{SBOMPresent, "payments-api", Pass, "CycloneDX"},
		{SBOMPresent, "ledger", Pass, "SPDX"},
		{SBOMPresent, "kyc-service", Fail, "no SBOM"},
		{SBOMQuality, "payments-api.cdx.json", Pass, "complete"},
		{SBOMQuality, "ledger.spdx.json", Fail, "package URLs"},
		{ProfileComplete, "Acme", Pass, ""},
	}
	for _, c := range cases {
		r := find(rs, c.check, c.subject)
		if r == nil {
			t.Errorf("%s %s: no result", c.check, c.subject)
			continue
		}
		if r.Status != c.want || !strings.Contains(r.Message, c.msg) {
			t.Errorf("%s %s: got %s %q, want %s containing %q", c.check, c.subject, r.Status, r.Message, c.want, c.msg)
		}
	}
	if find(rs, LogRetentionCloud, "acme-assets") != nil {
		t.Error("non-log bucket lifecycle treated as log storage")
	}
	if f.Files < 15 || len(f.Recognised) < 15 {
		t.Errorf("files %d recognised %d: %v", f.Files, len(f.Recognised), f.Recognised)
	}
}

func TestEmptyEvidenceIsNotCompliance(t *testing.T) {
	dir := t.TempDir()
	f, _ := inputs.Walk([]string{dir})
	p, _, _ := profile.Load(dir + "/missing.json")
	rs := Run(f, p, now)
	got := map[string]Status{}
	for _, r := range rs {
		got[r.Check] = r.Status
	}
	if got[IncidentPlan] != Fail || got[POCDeclared] != Fail || got[ProfileComplete] != Fail {
		t.Errorf("empty evidence: %v", got)
	}
	if _, ok := got[LogRetentionCloud]; ok {
		t.Error("retention passed without evidence")
	}
}

func TestSystemdSpans(t *testing.T) {
	for in, want := range map[string]int{"6month": 182, "1y": 365, "180d": 180, "2w": 14, "1y 6month": 547} {
		dir := t.TempDir()
		f := &inputs.Facts{}
		_ = dir
		f2, _ := inputs.Walk([]string{writeJournald(t, in)})
		*f = *f2
		if len(f.LogStores) != 1 || f.LogStores[0].RetentionDays != want {
			t.Errorf("%s: %+v", in, f.LogStores)
		}
	}
}

func writeJournald(t *testing.T, span string) string {
	t.Helper()
	dir := t.TempDir()
	p := dir + "/journald.conf"
	if err := writeFile(p, fmt.Sprintf("[Journal]\nMaxRetentionSec=%s\n", span)); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeFile(p, s string) error { return os.WriteFile(p, []byte(s), 0o644) }
