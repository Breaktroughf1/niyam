package inputs

import (
	"fmt"
	"regexp"
	"strings"
)

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func num(m map[string]any, k string) (int, bool) {
	switch v := m[k].(type) {
	case float64:
		return int(v), true
	case string:
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil {
			return n, true
		}
	}
	return 0, false
}

func boolean(m map[string]any, k string, def bool) bool {
	if b, ok := m[k].(bool); ok {
		return b
	}
	return def
}

func list(v any) []map[string]any {
	arr, _ := v.([]any)
	out := make([]map[string]any, 0, len(arr))
	for _, e := range arr {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

var arnRegion = regexp.MustCompile(`^arn:aws[a-z-]*:[a-z0-9-]+:([a-z0-9-]+):`)

func regionFromARN(arn string) string {
	if m := arnRegion.FindStringSubmatch(arn); m != nil {
		return m[1]
	}
	return ""
}

// --- AWS CLI exports ---------------------------------------------------------

// aws logs describe-log-groups
func (f *Facts) awsLogGroups(src string, m map[string]any) {
	f.recognise(src, "aws logs describe-log-groups")
	f.AWSEvidence = true
	for _, g := range list(m["logGroups"]) {
		days, ok := num(g, "retentionInDays")
		if !ok {
			days = Unlimited // no retention policy = never expire
		}
		f.LogStores = append(f.LogStores, LogStore{Kind: "cloudwatch-log-group", Cloud: true, Name: str(g, "logGroupName"),
			Region: regionFromARN(str(g, "arn")), RetentionDays: days, Source: src})
	}
}

// aws cloudtrail describe-trails (optionally merged with get-trail-status as "IsLogging")
func (f *Facts) awsTrails(src string, m map[string]any) {
	f.recognise(src, "aws cloudtrail describe-trails")
	f.AWSEvidence = true
	for _, t := range list(m["trailList"]) {
		f.Trails = append(f.Trails, Trail{Name: str(t, "Name"), MultiRegion: boolean(t, "IsMultiRegionTrail", false),
			LogFileValidation: boolean(t, "LogFileValidationEnabled", false), Logging: boolean(t, "IsLogging", true), Source: src})
	}
}

// aws ec2 describe-flow-logs
func (f *Facts) awsFlowLogs(src string, m map[string]any) {
	f.recognise(src, "aws ec2 describe-flow-logs")
	f.AWSEvidence = true
	for _, fl := range list(m["FlowLogs"]) {
		f.FlowLogs = append(f.FlowLogs, FlowLog{ID: str(fl, "FlowLogId"), Source: src})
	}
}

// az monitor log-analytics workspace list / gcloud logging buckets list
func (f *Facts) cloudList(src string, arr []any) {
	items := list(arr)
	if len(items) == 0 {
		return
	}
	switch {
	case items[0]["retentionInDays"] != nil && items[0]["location"] != nil:
		f.recognise(src, "az monitor log-analytics workspace list")
		for _, w := range items {
			days, _ := num(w, "retentionInDays")
			f.LogStores = append(f.LogStores, LogStore{Kind: "azure-log-analytics", Cloud: true, Name: str(w, "name"),
				Region: strings.ToLower(strings.ReplaceAll(str(w, "location"), " ", "")), RetentionDays: days, Source: src})
		}
	case strings.Contains(str(items[0], "name"), "/buckets/"):
		f.recognise(src, "gcloud logging buckets list")
		for _, b := range items {
			days, ok := num(b, "retentionDays")
			if !ok {
				days = 30 // GCP default
			}
			name := str(b, "name")
			f.LogStores = append(f.LogStores, LogStore{Kind: "gcp-log-bucket", Cloud: true, Name: name,
				Region: gcpLocation(name), RetentionDays: days, Source: src})
		}
	}
}

var gcpLoc = regexp.MustCompile(`/locations/([a-z0-9-]+)/`)

func gcpLocation(name string) string {
	if m := gcpLoc.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return ""
}

// --- Terraform plan / state JSON -------------------------------------------------

type tfResource struct {
	address, typ string
	values       map[string]any
}

func collectModule(mod map[string]any, out *[]tfResource) {
	for _, r := range list(mod["resources"]) {
		v, _ := r["values"].(map[string]any)
		*out = append(*out, tfResource{address: str(r, "address"), typ: str(r, "type"), values: v})
	}
	for _, c := range list(mod["child_modules"]) {
		collectModule(c, out)
	}
}

func tfProviderRegion(t map[string]any, provider string) string {
	cfg, _ := t["configuration"].(map[string]any)
	pc, _ := cfg["provider_config"].(map[string]any)
	p, _ := pc[provider].(map[string]any)
	ex, _ := p["expressions"].(map[string]any)
	for _, key := range []string{"region", "location"} {
		r, _ := ex[key].(map[string]any)
		if s := str(r, "constant_value"); s != "" {
			return s
		}
	}
	return ""
}

func (f *Facts) terraform(src string, t map[string]any) {
	var res []tfResource
	kind := "plan"
	if pv, ok := t["planned_values"].(map[string]any); ok {
		if rm, ok := pv["root_module"].(map[string]any); ok {
			collectModule(rm, &res)
		}
	} else if v, ok := t["values"].(map[string]any); ok {
		kind = "state"
		if rm, ok := v["root_module"].(map[string]any); ok {
			collectModule(rm, &res)
		}
	}
	f.recognise(src, fmt.Sprintf("terraform %s JSON, %d resources", kind, len(res)))
	awsRegion := tfProviderRegion(t, "aws")
	region := func(v map[string]any) string {
		if r := regionFromARN(str(v, "arn")); r != "" {
			return r
		}
		return awsRegion
	}
	label := func(r tfResource) string {
		for _, k := range []string{"name", "bucket_id"} {
			if n := str(r.values, k); n != "" {
				return r.address + " (" + n + ")"
			}
		}
		return r.address
	}
	for _, r := range res {
		v := r.values
		if v == nil {
			continue
		}
		switch r.typ {
		case "aws_cloudwatch_log_group":
			f.AWSEvidence = true
			days, _ := num(v, "retention_in_days")
			if days == 0 {
				days = Unlimited
			}
			f.LogStores = append(f.LogStores, LogStore{Kind: "cloudwatch-log-group", Cloud: true, Name: label(r),
				Region: region(v), RetentionDays: days, Source: src})
		case "aws_cloudtrail":
			f.AWSEvidence = true
			f.Trails = append(f.Trails, Trail{Name: label(r), MultiRegion: boolean(v, "is_multi_region_trail", false),
				LogFileValidation: boolean(v, "enable_log_file_validation", false), Logging: boolean(v, "enable_logging", true), Source: src})
		case "aws_flow_log":
			f.AWSEvidence = true
			f.FlowLogs = append(f.FlowLogs, FlowLog{ID: label(r), Source: src})
		case "aws_s3_bucket_lifecycle_configuration":
			bucket := str(v, "bucket")
			if !strings.Contains(strings.ToLower(bucket+r.address), "log") && !strings.Contains(strings.ToLower(bucket), "trail") {
				continue
			}
			shortest := Unlimited
			for _, rule := range list(v["rule"]) {
				if str(rule, "status") != "Enabled" {
					continue
				}
				for _, e := range list(rule["expiration"]) {
					if d, ok := num(e, "days"); ok && d > 0 && (shortest == Unlimited || d < shortest) {
						shortest = d
					}
				}
			}
			if shortest != Unlimited {
				f.LogStores = append(f.LogStores, LogStore{Kind: "s3-lifecycle", Cloud: true, Name: r.address + " (" + bucket + ")",
					Region: awsRegion, RetentionDays: shortest, Note: "objects expire by lifecycle rule", Source: src})
			}
		case "azurerm_log_analytics_workspace":
			days, ok := num(v, "retention_in_days")
			if !ok {
				days = 30 // provider default
			}
			f.LogStores = append(f.LogStores, LogStore{Kind: "azure-log-analytics", Cloud: true, Name: label(r),
				Region: strings.ToLower(strings.ReplaceAll(str(v, "location"), " ", "")), RetentionDays: days, Source: src})
		case "google_logging_project_bucket_config":
			days, ok := num(v, "retention_days")
			if !ok {
				days = 30
			}
			f.LogStores = append(f.LogStores, LogStore{Kind: "gcp-log-bucket", Cloud: true, Name: label(r),
				Region: str(v, "location"), RetentionDays: days, Source: src})
		}
	}
}

// --- Elasticsearch ILM -------------------------------------------------------

func (f *Facts) ilm(src string, m map[string]any) {
	check := func(name string, pol map[string]any) bool {
		phases, _ := pol["phases"].(map[string]any)
		del, _ := phases["delete"].(map[string]any)
		if phases == nil {
			return false
		}
		days := Unlimited
		if age := str(del, "min_age"); age != "" {
			d, err := parseAge(age)
			if err != nil {
				f.Warnings = append(f.Warnings, fmt.Sprintf("%s: %s: %v", src, name, err))
				return true
			}
			days = d
		}
		f.LogStores = append(f.LogStores, LogStore{Kind: "elasticsearch-ilm", Name: name, RetentionDays: days, Source: src})
		return true
	}
	found := false
	if pol, ok := m["policy"].(map[string]any); ok {
		found = check("policy", pol)
	} else {
		for name, v := range m { // GET _ilm/policy response
			if inner, ok := v.(map[string]any); ok {
				if pol, ok := inner["policy"].(map[string]any); ok {
					found = check(name, pol) || found
				}
			}
		}
	}
	if found {
		f.recognise(src, "Elasticsearch ILM policy")
	}
}

var ageRe = regexp.MustCompile(`^(\d+)(d|h|m|s|ms)$`)

func parseAge(s string) (int, error) {
	m := ageRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, fmt.Errorf("unrecognised age %q", s)
	}
	var n int
	_, _ = fmt.Sscanf(m[1], "%d", &n)
	switch m[2] {
	case "d":
		return n, nil
	case "h":
		return n / 24, nil
	}
	return 0, nil
}
