// Command proctor runs the agentrunner egress ext_proc server: Envoy sends
// request headers, the static policy decides, and denials are structured 403s.
//
// Fail closed: an empty allowlist denies every host.
package main

import (
	"flag"
	"log/slog"
	"os"

	"github.com/wrossmorrow/envoy-extproc-sdk-go"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctorsrv"
)

// allowList collects repeatable --allow flags.
type allowList []string

func (a *allowList) String() string { return "" }

func (a *allowList) Set(v string) error {
	*a = append(*a, v)
	return nil
}

func main() {
	var allow allowList
	serverOptionsPath := flag.String("server-options", "", "path to extproc server options YAML (see SDK NewServerOptionsFromYaml); defaults apply when unset")
	namespace := flag.String("namespace", "", "static caller namespace stub (TokenReview cache lands in a later milestone)")
	serviceAccount := flag.String("service-account", "", "static caller service-account stub (TokenReview cache lands in a later milestone)")
	flag.Var(&allow, "allow", "allowlist entry (repeatable; exact hostname or *.wildcard). Empty => deny-all (fail closed).")
	flag.Parse()

	opts := extproc.NewDefaultServerOptions()
	if *serverOptionsPath != "" {
		var err error
		opts, err = extproc.NewServerOptionsFromYaml(*serverOptionsPath)
		if err != nil {
			slog.Error("failed to load server options", "path", *serverOptionsPath, "error", err)
			os.Exit(1)
		}
	}

	p := policy.NewPolicy(allow)
	logger := slog.Default()
	proc := proctorsrv.NewEgressProcessor(p, proctorsrv.NewStaticCallerResolver(*namespace, *serviceAccount), logger)
	if err := extproc.Serve(opts, proc, logger); err != nil {
		logger.Error("ext_proc server exited", "error", err)
		os.Exit(1)
	}
}
