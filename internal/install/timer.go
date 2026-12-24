package install

import (
	"fmt"
	"strings"

	"github.com/axel7083/podman-security-hook/internal/config"
	"github.com/axel7083/podman-security-hook/internal/spec"
)

// Unit names. Quadlet turns podman-security-hook-db.container into the .service that the
// timer of the same name starts.
const (
	unitName        = "podman-security-hook-db"
	QuadletFileName = unitName + ".container"
	TimerName       = unitName + ".timer"
)

// QuadletContent runs "grype db update" on the DB volume. It has no [Install] section: the
// timer starts it. The scanner annotation keeps the hook away from it, because it must
// run even when the DB is missing or too old. Hooks up to v0.1.0 need the skip one.
func QuadletContent(cfg config.Config) string {
	// systemd expands % specifiers in unit files.
	esc := func(s string) string { return strings.ReplaceAll(s, "%", "%%") }
	return fmt.Sprintf(`# Written by podman-security-hook install. scannerImage and dbVolume come from the
# settings file: run install again after changing them.
[Unit]
Description=Update the podman-security-hook vulnerability DB

[Container]
Image=%s
Pull=missing
Exec=db update
Volume=%s:/db
Environment=GRYPE_DB_CACHE_DIR=/db
Annotation=%s=true %s=true
SecurityLabelDisable=true

[Service]
Type=oneshot
TimeoutStartSec=15min
# For example no network yet after boot.
Restart=on-failure
RestartSec=10min
`, esc(cfg.ScannerImage), esc(cfg.DBVolume), spec.AnnotationScanner, spec.AnnotationSkip)
}

// TimerContent starts the update at boot and every 12 hours. OnCalendar rather than a
// monotonic interval: it uses the wall clock, so time spent suspended counts.
const TimerContent = `# Written by podman-security-hook install
[Unit]
Description=Update the podman-security-hook vulnerability DB at boot and every 12 hours

[Timer]
OnStartupSec=1min
OnCalendar=00/12:00
RandomizedDelaySec=5min

[Install]
WantedBy=timers.target
`
