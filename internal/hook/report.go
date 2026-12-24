package hook

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/axel7083/podman-security-hook/internal/scanner"
)

// Report records a blocked container, for "podman-security-hook last" and for tools such
// as a Podman Desktop extension.
type Report struct {
	Time        time.Time         `json:"time"`
	ContainerID string            `json:"containerId,omitempty"`
	ImageID     string            `json:"imageId,omitempty"`
	ImageName   string            `json:"imageName,omitempty"`
	Threshold   float64           `json:"threshold"`
	Blocking    []scanner.Finding `json:"blocking,omitempty"`
	Error       string            `json:"error,omitempty"` // set when blocked because the scan failed
}

// keepReports bounds the reports directory.
const keepReports = 100

// SaveReport writes r as <time>-<container>.json and prunes old reports.
func SaveReport(dir string, r Report) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%s-%s.json", r.Time.UTC().Format("20060102T150405.000000000Z"), short(r.ContainerID))
	tmp := filepath.Join(dir, "."+name)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	names := reportNames(dir)
	for len(names) > keepReports {
		_ = os.Remove(filepath.Join(dir, names[0]))
		names = names[1:]
	}
	return nil
}

func reportNames(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // names start with a sortable UTC time
	return names
}

// LastReport returns the most recent report, or nil.
func LastReport(dir string) (*Report, error) {
	names := reportNames(dir)
	if len(names) == 0 {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, names[len(names)-1]))
	if err != nil {
		return nil, err
	}
	var r Report
	return &r, json.Unmarshal(b, &r)
}
