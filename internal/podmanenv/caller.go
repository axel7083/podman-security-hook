package podmanenv

import (
	"fmt"
	"os"
	"slices"
	"strings"
)

// callerVars are the variables of the calling podman that the nested one needs, to use the
// same storage, settings and proxy.
var callerVars = []string{
	"HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
}

// CallerEnv returns those variables from the podman process that runs the hook: podman only
// gives a hook the variables of its JSON file. Nil when they can't be read.
func CallerEnv() []string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", os.Getppid()))
	if err != nil {
		return nil
	}
	return filterCaller(string(b))
}

func filterCaller(environ string) []string {
	var env []string
	for _, kv := range strings.Split(environ, "\x00") {
		if k, v, ok := strings.Cut(kv, "="); ok && v != "" && slices.Contains(callerVars, k) {
			env = append(env, kv)
		}
	}
	return env
}
