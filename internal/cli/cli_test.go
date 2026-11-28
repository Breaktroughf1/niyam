package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var fixed = time.Date(2026, 11, 27, 6, 0, 0, 0, time.UTC) // 11:30 IST

type res struct {
	code     int
	out, err string
}

func run(args ...string) res {
	var o, e bytes.Buffer
	code := Run(args, Env{Stdout: &o, Stderr: &e, Now: func() time.Time { return fixed }})
	return res{code, o.String(), e.String()}
}

const sample = "../../testdata/sample"

func TestScanFormats(t *testing.T) {
	prof := filepath.Join(sample, "niyam.json")
	r := run("scan", sample, "--profile", prof)
	if r.code != ExitPolicy || !strings.Contains(r.out, "[Not met] CERTIN-04") {
		t.Fatalf("text: %d %s", r.code, r.err)
	}
	r = run("scan", sample, "--profile", prof, "--format", "markdown", "--references", writeRefs(t))
	for _, want := range []string{"# Compliance evidence pack", "| CERTIN-01 Clock synchronisation |", "Direction (i) — confirm",
		"❌ Not met", "**How to fix:**", "## Evidence inventory", "terraform plan JSON", "SEBI Cybersecurity"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	r = run("scan", sample, "--profile", prof, "--format", "sarif", "--fail-on", "none")
	if r.code != ExitOK {
		t.Fatalf("sarif: %d %s", r.code, r.err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(r.out), &doc); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, x := range doc.Runs[0].Results {
		counts[x.RuleID]++
	}
	// The same journald finding supports CERT-In and CSCRF controls but is reported once.
	if counts["NY-LOG-006"] != 3 || counts["NY-LOG-002"] != 2 {
		t.Errorf("sarif dedup: %v", counts)
	}
	r = run("scan", sample, "--profile", prof, "--format", "json", "--fail-on", "none")
	var js struct {
		Packs []struct {
			ID string `json:"id"`
		} `json:"packs"`
	}
	if json.Unmarshal([]byte(r.out), &js) != nil || len(js.Packs) != 2 {
		t.Errorf("json packs: %s", r.out[:min(200, len(r.out))])
	}
}

func writeRefs(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "refs.json")
	os.WriteFile(p, []byte(`{"CERTIN-01":"Direction (i) — confirm"}`), 0o644)
	return p
}

func TestCSCRFRetentionTarget(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "logs.json"), []byte(`{"logGroups":[{"logGroupName":"/app","retentionInDays":365,"arn":"arn:aws:logs:ap-south-1:1:log-group:/app"}]}`), 0o644)
	prof := filepath.Join(dir, "niyam.json")
	os.WriteFile(prof, []byte(`{"organisation":"X","entityTypes":["body-corporate"],"logRetentionDays":180,"sebiCscrf":{"category":"mii","logRetentionDays":730}}`), 0o644)
	r := run("scan", dir, "--profile", prof, "--format", "json", "--fail-on", "none")
	var js struct {
		Packs []struct {
			Controls []struct {
				ID     string `json:"id"`
				Status string `json:"status"`
			} `json:"controls"`
		} `json:"packs"`
	}
	if err := json.Unmarshal([]byte(r.out), &js); err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, p := range js.Packs {
		for _, c := range p.Controls {
			status[c.ID] = c.Status
		}
	}
	if status["CERTIN-04"] == "Not met" || status["CSCRF-02"] != "Not met" {
		t.Errorf("365 days meets CERT-In 180 but not a 730-day CSCRF target: %v", status)
	}
}

func TestFailOnAndProfileErrors(t *testing.T) {
	dir := t.TempDir()
	if r := run("scan", dir, "--profile", filepath.Join(dir, "none.json"), "--fail-on", "partial"); r.code != ExitPolicy {
		t.Errorf("empty evidence must not pass: %d", r.code)
	}
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"logRetentionDays":90}`), 0o644)
	if r := run("scan", dir, "--profile", bad); r.code != ExitUsage || !strings.Contains(r.err, "180") {
		t.Errorf("retention below 180 accepted: %+v", r)
	}
	os.WriteFile(bad, []byte(`{"sebiCscrf":{"category":"large"}}`), 0o644)
	if r := run("scan", dir, "--profile", bad); r.code != ExitUsage {
		t.Errorf("bad CSCRF category accepted: %+v", r)
	}
	if r := run("scan", dir, "--fail-on", "sometimes"); r.code != ExitUsage {
		t.Errorf("bad --fail-on: %d", r.code)
	}
}

func TestInit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "niyam.json")
	if r := run("init", "--profile", p); r.code != 0 {
		t.Fatal(r.err)
	}
	if r := run("init", "--profile", p); r.code != ExitUsage {
		t.Error("init overwrote an existing profile")
	}
}

func TestIncident(t *testing.T) {
	prof := filepath.Join(sample, "niyam.json")
	r := run("incident", "new", "--category", "14", "--detected", "2026-11-27T09:00:00+05:30", "--profile", prof, "--summary", "UPI API abuse")
	if r.code != 0 {
		t.Fatal(r.err)
	}
	for _, want := range []string{"27 Nov 2026, 15:00 IST", "3h30m0s remaining", "- [x] 14. Attacks or incidents affecting digital payment systems",
		"incident@cert-in.org.in", "Priya Raman", "Also report to | SEBI"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("worksheet missing %q\n%s", want, r.out)
		}
	}
	r = run("incident", "new", "--category", "11", "--detected", "2026-11-26T20:00:00+05:30", "--profile", prof)
	if !strings.Contains(r.out, "OVERDUE by 9h30m0s") {
		t.Errorf("overdue not flagged: %s", r.out)
	}
	if r := run("incident", "new", "--category", "21", "--detected", "now"); r.code != ExitUsage {
		t.Error("invalid category accepted")
	}
	if r := run("incident", "categories"); !strings.Contains(r.out, "20  Attacks") {
		t.Errorf("categories: %s", r.out)
	}
}
