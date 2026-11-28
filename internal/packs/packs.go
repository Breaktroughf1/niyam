// Package packs maps checks to regulatory controls and rolls results up.
package packs

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/Breaktroughf1/niyam/internal/checks"
)

//go:embed *.json
var files embed.FS

// Control is one regulatory requirement.
type Control struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Requirement    string   `json:"requirement"`
	Checks         []string `json:"checks"`
	CSCRFRetention bool     `json:"cscrfRetention,omitempty"`
}

// Pack is a set of controls for one regulation.
type Pack struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Note     string    `json:"note"`
	Controls []Control `json:"controls"`
}

// Statuses.
const (
	Met         = "Met"
	Partial     = "Partially met"
	NotMet      = "Not met"
	NotAssessed = "Not assessed"
)

// Load returns the embedded pack with the given file stem.
func Load(name string) (*Pack, error) {
	data, err := files.ReadFile(name + ".json")
	if err != nil {
		return nil, fmt.Errorf("unknown pack %q", name)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Pack
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("pack %s: %w", name, err)
	}
	for _, c := range p.Controls {
		for _, id := range c.Checks {
			if _, ok := checks.Catalog[id]; !ok {
				return nil, fmt.Errorf("pack %s: control %s references unknown check %s", name, c.ID, id)
			}
		}
	}
	return &p, nil
}

// Names lists the embedded packs.
func Names() []string {
	entries, _ := files.ReadDir(".")
	var out []string
	for _, e := range entries {
		out = append(out, e.Name()[:len(e.Name())-len(".json")])
	}
	sort.Strings(out)
	return out
}

// ControlResult is a rolled-up control.
type ControlResult struct {
	Pack        string          `json:"pack"`
	ID          string          `json:"id"`
	Title       string          `json:"title"`
	Requirement string          `json:"requirement"`
	Reference   string          `json:"reference"`
	Status      string          `json:"status"`
	Results     []checks.Result `json:"results"`
}

// Evaluate rolls results up into control statuses. cscrfResults are used
// for controls marked cscrfRetention (evaluated against the CSCRF target).
func Evaluate(p *Pack, results, cscrfResults []checks.Result, refs map[string]string) []ControlResult {
	var out []ControlResult
	for _, c := range p.Controls {
		src := results
		if c.CSCRFRetention && cscrfResults != nil {
			src = cscrfResults
		}
		want := map[string]bool{}
		for _, id := range c.Checks {
			want[id] = true
		}
		cr := ControlResult{Pack: p.ID, ID: c.ID, Title: c.Title, Requirement: c.Requirement, Reference: refs[c.ID],
			Results: []checks.Result{}}
		if cr.Reference == "" {
			cr.Reference = "to be confirmed"
		}
		var pass, warn, fail int
		for _, r := range src {
			if !want[r.Check] {
				continue
			}
			cr.Results = append(cr.Results, r)
			switch r.Status {
			case checks.Pass:
				pass++
			case checks.Warn:
				warn++
			case checks.Fail:
				fail++
			}
		}
		switch {
		case fail > 0:
			cr.Status = NotMet
		case warn > 0:
			cr.Status = Partial
		case pass > 0:
			cr.Status = Met
		default:
			cr.Status = NotAssessed
		}
		sort.SliceStable(cr.Results, func(i, j int) bool { return rank(cr.Results[i].Status) < rank(cr.Results[j].Status) })
		out = append(out, cr)
	}
	return out
}

func rank(s checks.Status) int {
	return map[checks.Status]int{checks.Fail: 0, checks.Warn: 1, checks.Pass: 2}[s]
}

// LoadReferences reads {"CERTIN-01": "Direction (i)", ...}.
func LoadReferences(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}
