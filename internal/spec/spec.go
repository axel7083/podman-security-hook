// Package spec reads the parts of the OCI runtime spec (config.json) the hook needs.
//
// The hook must write the original bytes back to stdout, so callers keep the raw input and
// only use Spec to read values.
package spec

import (
	"encoding/json"
	"errors"
	"path"
	"strings"
)

// Annotations understood by the hook. Annotations (not labels) are used because labels
// are not part of the OCI spec podman hands to hooks.
const (
	// AnnotationSkip lets a user opt a container out: podman run --annotation io.podman-security-hook.skip=true
	AnnotationSkip = "io.podman-security-hook.skip"
	// AnnotationScanner marks the hook's own grype container.
	AnnotationScanner = "io.podman-security-hook.scanner"
)

// Spec is a partial OCI runtime spec.
type Spec struct {
	Root struct {
		Path string `json:"path"`
	} `json:"root"`
	Process *struct {
		Args []string `json:"args"`
	} `json:"process"`
	Annotations map[string]string `json:"annotations"`
}

// Parse decodes a partial spec.
func Parse(raw []byte) (*Spec, error) {
	var s Spec
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	if s.Root.Path == "" {
		return nil, errors.New("spec has no root.path")
	}
	return &s, nil
}

// Args returns process.args, or nil.
func (s *Spec) Args() []string {
	if s.Process == nil {
		return nil
	}
	return s.Process.Args
}

func (s *Spec) annotationTrue(key string) bool {
	v, ok := s.Annotations[key]
	return ok && strings.EqualFold(strings.TrimSpace(v), "true")
}

// UserSkip reports whether the user opted out with the skip annotation.
func (s *Spec) UserSkip() bool { return s.annotationTrue(AnnotationSkip) }

// ClaimsScanner reports whether the container carries the scanner annotation.
func (s *Spec) ClaimsScanner() bool { return s.annotationTrue(AnnotationScanner) }

// LooksLikeScanner reports whether the container is shaped like one of the hook's own grype
// containers: the scanner annotation, and "grype dir:/scan" (a scan) or "grype db" (DB
// maintenance).
// Callers should also check the image when they can resolve it.
func (s *Spec) LooksLikeScanner() bool {
	if !s.ClaimsScanner() {
		return false
	}
	a := s.Args()
	return len(a) >= 2 && path.Base(a[0]) == "grype" && (a[1] == "dir:/scan" || a[1] == "db")
}
