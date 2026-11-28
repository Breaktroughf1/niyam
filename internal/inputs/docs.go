package inputs

import (
	"bufio"
	"regexp"
	"strings"
	"time"
)

func (f *Facts) securityTxt(src, data string) {
	s := SecurityTxt{Source: src}
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "contact":
			s.Contacts = append(s.Contacts, v)
		case "expires":
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				s.Expires = t
			}
		}
	}
	f.recognise(src, "security.txt")
	f.SecurityTxt = append(f.SecurityTxt, s)
}

var (
	irName   = regexp.MustCompile(`(?i)incident|ir[-_]?plan|crisis|breach|cyber[-_]?security[-_]?policy|ccmp`)
	irHeader = regexp.MustCompile(`(?im)^#{1,3}\s.*incident\s+(response|management|handling|reporting)`)
	certIn   = regexp.MustCompile(`(?i)cert-?in`)
	sixHours = regexp.MustCompile(`(?i)\b(six|6)\s*(\(6\)\s*)?hours?\b`)
	email    = regexp.MustCompile(`(?i)incident@cert-in\.org\.in`)
)

func (f *Facts) doc(src, name, data string) {
	if !irName.MatchString(name) && !irHeader.MatchString(data) {
		return
	}
	f.recognise(src, "incident response document")
	f.Docs = append(f.Docs, Doc{Source: src, MentionsCERTIn: certIn.MatchString(data),
		SixHours: sixHours.MatchString(data), ReportingEmail: email.MatchString(data)})
}

func (f *Facts) cyclonedx(src string, m map[string]any) {
	s := SBOM{Source: src, Format: "CycloneDX", SpecVersion: str(m, "specVersion")}
	meta, _ := m["metadata"].(map[string]any)
	s.HasTimestamp = str(meta, "timestamp") != ""
	if comp, ok := meta["component"].(map[string]any); ok {
		s.Subject = str(comp, "name")
	}
	var walk func([]map[string]any)
	walk = func(cs []map[string]any) {
		for _, c := range cs {
			s.Components++
			if str(c, "version") != "" {
				s.WithVersion++
			}
			if str(c, "purl") != "" {
				s.WithPURL++
			}
			walk(list(c["components"]))
		}
	}
	walk(list(m["components"]))
	f.recognise(src, "CycloneDX SBOM")
	f.SBOMs = append(f.SBOMs, s)
}

func (f *Facts) spdx(src string, m map[string]any) {
	s := SBOM{Source: src, Format: "SPDX", SpecVersion: strings.TrimPrefix(str(m, "spdxVersion"), "SPDX-"), Subject: str(m, "name")}
	ci, _ := m["creationInfo"].(map[string]any)
	s.HasTimestamp = str(ci, "created") != ""
	for _, p := range list(m["packages"]) {
		s.Components++
		if str(p, "versionInfo") != "" {
			s.WithVersion++
		}
		for _, ref := range list(p["externalRefs"]) {
			if str(ref, "referenceType") == "purl" {
				s.WithPURL++
				break
			}
		}
	}
	f.recognise(src, "SPDX SBOM")
	f.SBOMs = append(f.SBOMs, s)
}
