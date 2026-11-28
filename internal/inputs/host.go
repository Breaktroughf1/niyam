package inputs

import (
	"bufio"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

func (f *Facts) ntp(src, name, data string) {
	cfg := NTPConfig{Source: src}
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		switch {
		case name == "timesyncd.conf" && (strings.HasPrefix(line, "NTP=") || strings.HasPrefix(line, "FallbackNTP=")):
			_, v, _ := strings.Cut(line, "=")
			cfg.Servers = append(cfg.Servers, strings.Fields(v)...)
		case len(fields) >= 2 && (fields[0] == "server" || fields[0] == "pool" || fields[0] == "peer"):
			cfg.Servers = append(cfg.Servers, fields[1])
		}
	}
	f.recognise(src, "time synchronisation config")
	f.NTP = append(f.NTP, cfg)
}

var spanRe = regexp.MustCompile(`(?i)(\d+)\s*(years?|y|months?|month|M|weeks?|w|days?|d|hours?|h|minutes?|min|m|seconds?|sec|s)\b`)

// systemdDays parses a systemd time span ("6month", "1y", "180d") to days.
func systemdDays(v string) (int, error) {
	v = strings.TrimSpace(v)
	if v == "0" || v == "" {
		return Unlimited, nil
	}
	matches := spanRe.FindAllStringSubmatch(v, -1)
	if matches == nil {
		return 0, fmt.Errorf("unrecognised time span %q", v)
	}
	total := 0.0
	for _, m := range matches {
		n, _ := strconv.Atoi(m[1])
		unit := strings.ToLower(m[2])
		switch {
		case strings.HasPrefix(unit, "y"):
			total += float64(n) * 365.25
		case m[2] == "M" || strings.HasPrefix(unit, "month"):
			total += float64(n) * 30.44
		case strings.HasPrefix(unit, "w"):
			total += float64(n) * 7
		case strings.HasPrefix(unit, "d"):
			total += float64(n)
		case strings.HasPrefix(unit, "h"):
			total += float64(n) / 24
		}
	}
	return int(total), nil
}

func (f *Facts) journald(src, data string) {
	store := LogStore{Kind: "journald", Name: "systemd-journald", RetentionDays: Unlimited, Source: src,
		Note: "no MaxRetentionSec: retention is bounded only by disk usage limits"}
	sc := bufio.NewScanner(strings.NewReader(data))
	line := 0
	for sc.Scan() {
		line++
		t := strings.TrimSpace(sc.Text())
		if k, v, ok := strings.Cut(t, "="); ok && strings.TrimSpace(k) == "MaxRetentionSec" {
			d, err := systemdDays(v)
			if err != nil {
				f.Warnings = append(f.Warnings, fmt.Sprintf("%s:%d: %v", src, line, err))
				continue
			}
			store.RetentionDays, store.Line, store.Note = d, line, ""
		}
	}
	f.recognise(src, "journald.conf")
	f.LogStores = append(f.LogStores, store)
}

var periodDays = map[string]int{"hourly": 0, "daily": 1, "weekly": 7, "monthly": 30, "yearly": 365}

type rotateState struct {
	period int
	rotate int
	maxage int
	set    bool
}

func (r rotateState) days() int {
	d := r.period * r.rotate
	if r.period == 0 { // hourly
		d = r.rotate / 24
	}
	if r.maxage > 0 && (r.maxage < d || r.rotate < 0) {
		d = r.maxage
	}
	if r.rotate < 0 && r.maxage == 0 {
		return Unlimited
	}
	return d
}

// logrotate: global directives apply to every block unless overridden. Files
// in logrotate.d inherit logrotate.conf's defaults (weekly, rotate 4 when
// unset) — we assume distribution defaults for files read on their own.
func (f *Facts) logrotate(src, data string) {
	global := rotateState{period: 7, rotate: 4}
	var cur *rotateState
	var curName string
	curLine := 0
	sc := bufio.NewScanner(strings.NewReader(data))
	line := 0
	apply := func(st *rotateState, fields []string) {
		switch fields[0] {
		case "daily", "weekly", "monthly", "yearly", "hourly":
			st.period = periodDays[fields[0]]
			st.set = true
		case "rotate":
			if len(fields) > 1 {
				st.rotate, _ = strconv.Atoi(fields[1])
				st.set = true
			}
		case "maxage":
			if len(fields) > 1 {
				st.maxage, _ = strconv.Atoi(fields[1])
				st.set = true
			}
		}
	}
	found := 0
	for sc.Scan() {
		line++
		t := strings.TrimSpace(sc.Text())
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasSuffix(t, "{") {
			c := global
			cur, curName, curLine = &c, strings.TrimSpace(strings.TrimSuffix(t, "{")), line
			continue
		}
		if t == "}" && cur != nil {
			f.LogStores = append(f.LogStores, LogStore{Kind: "logrotate", Name: curName, RetentionDays: cur.days(),
				Source: src, Line: curLine})
			cur = nil
			found++
			continue
		}
		fields := strings.Fields(t)
		if cur != nil {
			apply(cur, fields)
		} else {
			apply(&global, fields)
		}
	}
	if found == 0 && global.set {
		f.LogStores = append(f.LogStores, LogStore{Kind: "logrotate", Name: "global defaults", RetentionDays: global.days(), Source: src})
	}
	f.recognise(src, "logrotate config")
}

var lokiRet = regexp.MustCompile(`(?m)^\s*retention_period:\s*["']?(\d+)(h|d|w|y)["']?`)

func (f *Facts) loki(src, data string) {
	if !strings.Contains(data, "limits_config") && !strings.Contains(data, "compactor") {
		return
	}
	for _, m := range lokiRet.FindAllStringSubmatchIndex(data, -1) {
		n, _ := strconv.Atoi(data[m[2]:m[3]])
		days := map[string]int{"h": n / 24, "d": n, "w": n * 7, "y": n * 365}[data[m[4]:m[5]]]
		if n == 0 {
			days = Unlimited
		}
		f.LogStores = append(f.LogStores, LogStore{Kind: "loki", Name: "retention_period", RetentionDays: days,
			Source: src, Line: strings.Count(data[:m[0]], "\n") + 1})
		f.recognise(src, "Loki config")
	}
}
