// Package cli implements the niyam command line.
package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Breaktroughf1/niyam/internal/checks"
	"github.com/Breaktroughf1/niyam/internal/incident"
	"github.com/Breaktroughf1/niyam/internal/inputs"
	"github.com/Breaktroughf1/niyam/internal/packs"
	"github.com/Breaktroughf1/niyam/internal/profile"
	"github.com/Breaktroughf1/niyam/internal/report"
)

// Exit codes.
const (
	ExitOK      = 0
	ExitPolicy  = 1
	ExitUsage   = 2
	ExitRuntime = 3
)

// Version is set at build time.
var Version = "dev"

// Env carries process dependencies.
type Env struct {
	Stdout, Stderr io.Writer
	Now            func() time.Time
}

type usageError struct{ error }
type policyError struct{ error }

const usage = `niyam: CERT-In and SEBI CSCRF evidence from your cloud exports, hosts and repos.

Usage:
  niyam init      [--profile niyam.json]            write a profile template
  niyam scan      [flags] <path>...                 evaluate evidence and report
  niyam incident  new --category N --detected TIME  CERT-In incident worksheet with the 6-hour deadline
  niyam incident  categories                        list Annexure I incident types
  niyam checks                                      list checks
  niyam version

Exit codes: 0 ok, 1 controls not met (see --fail-on), 2 usage error, 3 runtime error.
`

// Run executes the CLI.
func Run(args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
		// Reproducible output (https://reproducible-builds.org/specs/source-date-epoch/).
		if v := os.Getenv("SOURCE_DATE_EPOCH"); v != "" {
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil {
				env.Now = func() time.Time { return time.Unix(sec, 0).UTC() }
			}
		}
	}
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return ExitUsage
	}
	var err error
	switch args[0] {
	case "init":
		err = cmdInit(args[1:], env)
	case "scan":
		err = cmdScan(args[1:], env)
	case "incident":
		err = cmdIncident(args[1:], env)
	case "checks":
		ids := make([]string, 0, len(checks.Catalog))
		for id := range checks.Catalog {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			fmt.Fprintf(env.Stdout, "%s  %s\n", id, checks.Catalog[id].Title)
		}
	case "version", "--version":
		fmt.Fprintln(env.Stdout, "niyam", Version)
	case "help", "-h", "--help":
		fmt.Fprint(env.Stdout, usage)
	default:
		fmt.Fprintf(env.Stderr, "niyam: unknown command %q\n\n%s", args[0], usage)
		return ExitUsage
	}
	var ue usageError
	var pe policyError
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.As(err, &ue):
		fmt.Fprintf(env.Stderr, "niyam: %v\n", err)
		return ExitUsage
	case errors.As(err, &pe):
		fmt.Fprintf(env.Stderr, "niyam: %v\n", err)
		return ExitPolicy
	}
	fmt.Fprintf(env.Stderr, "niyam: %v\n", err)
	return ExitRuntime
}

func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usageError{err}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos, args = append(pos, rest[0]), rest[1:]
	}
}

func cmdInit(args []string, env Env) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	path := fs.String("profile", "niyam.json", "profile path")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if _, err := os.Stat(*path); err == nil {
		return usageError{fmt.Errorf("%s already exists", *path)}
	}
	b, _ := json.MarshalIndent(profile.Default(), "", "  ")
	if err := os.WriteFile(*path, append(b, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "wrote %s: fill in certInPointOfContact, criticalSystems and (if SEBI-regulated) sebiCscrf.category\n", *path)
	return nil
}

func cmdScan(args []string, env Env) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	profPath := fs.String("profile", "niyam.json", "profile path")
	format := fs.String("format", "text", "output: "+strings.Join(report.Formats, ", "))
	output := fs.String("output", "", "write the report to a file")
	fs.StringVar(output, "o", "", "shorthand for --output")
	failOn := fs.String("fail-on", "not-met", "exit 1 when any control is: not-met, partial (partial or worse), or none")
	refsPath := fs.String("references", "", "JSON map of control ID to regulation reference")
	packList := fs.String("packs", "auto", "comma-separated packs ("+strings.Join(packs.Names(), ", ")+"); auto adds sebi-cscrf when the profile sets it")
	targets, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}
	if *failOn != "not-met" && *failOn != "partial" && *failOn != "none" {
		return usageError{fmt.Errorf("--fail-on must be not-met, partial or none")}
	}
	prof, found, err := profile.Load(*profPath)
	if err != nil {
		return usageError{err}
	}
	refs := map[string]string{}
	if *refsPath != "" {
		if refs, err = packs.LoadReferences(*refsPath); err != nil {
			return usageError{err}
		}
	}
	names := []string{"cert-in"}
	if *packList == "auto" {
		if prof.CSCRF != nil {
			names = append(names, "sebi-cscrf")
		}
	} else {
		names = strings.Split(*packList, ",")
	}
	facts, err := inputs.Walk(targets)
	if err != nil {
		return err
	}
	now := env.Now()
	results := checks.Run(facts, prof, now)
	var cscrfResults []checks.Result
	if prof.CSCRFRetention() != prof.LogRetentionDays {
		p2 := *prof
		p2.LogRetentionDays = prof.CSCRFRetention()
		cscrfResults = checks.Run(facts, &p2, now)
	}
	rep := &report.Report{Version: Version, Organisation: prof.Organisation, Generated: now, Targets: targets,
		ProfileFound: found, RetentionDays: prof.LogRetentionDays, Facts: facts}
	worst := 0
	for _, n := range names {
		pk, err := packs.Load(strings.TrimSpace(n))
		if err != nil {
			return usageError{err}
		}
		crs := packs.Evaluate(pk, results, cscrfResults, refs)
		for _, c := range crs {
			switch c.Status {
			case packs.NotMet:
				worst = max(worst, 2)
			case packs.Partial:
				worst = max(worst, 1)
			}
		}
		rep.Packs = append(rep.Packs, report.PackResult{ID: pk.ID, Title: pk.Title, Note: pk.Note, Controls: crs})
	}
	w := env.Stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	if err := report.Write(w, rep, *format); err != nil {
		return usageError{err}
	}
	switch {
	case *failOn == "not-met" && worst >= 2, *failOn == "partial" && worst >= 1:
		return policyError{fmt.Errorf("controls not met")}
	}
	return nil
}

func cmdIncident(args []string, env Env) error {
	if len(args) == 0 || (args[0] != "new" && args[0] != "categories") {
		return usageError{errors.New("use: niyam incident new | categories")}
	}
	if args[0] == "categories" {
		for i, c := range incident.Categories {
			fmt.Fprintf(env.Stdout, "%2d  %s\n", i+1, c)
		}
		return nil
	}
	fs := flag.NewFlagSet("incident new", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	cat := fs.Int("category", 0, "Annexure I category number (niyam incident categories)")
	detected := fs.String("detected", "", "when the incident was noticed: RFC 3339 (2026-11-27T10:15:00+05:30) or 'now'")
	summary := fs.String("summary", "", "one-line summary")
	profPath := fs.String("profile", "niyam.json", "profile path")
	out := fs.String("out", "", "write the worksheet to a file")
	if _, err := parse(fs, args[1:]); err != nil {
		return err
	}
	var t time.Time
	switch {
	case *detected == "now":
		t = env.Now()
	case *detected != "":
		var err error
		if t, err = time.Parse(time.RFC3339, *detected); err != nil {
			return usageError{fmt.Errorf("--detected: %w", err)}
		}
	default:
		return usageError{errors.New("--detected is required (the time the incident was noticed)")}
	}
	prof, _, err := profile.Load(*profPath)
	if err != nil {
		return usageError{err}
	}
	w := env.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	if err := incident.Write(w, incident.Params{Category: *cat, Detected: t, Summary: *summary, Now: env.Now()}, prof); err != nil {
		return usageError{err}
	}
	fmt.Fprintf(env.Stderr, "report to %s by %s\n", incident.ReportingEmail,
		incident.Deadline(t).In(incident.IST).Format("02 Jan 2006 15:04 IST"))
	return nil
}
