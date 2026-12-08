// Command demo runs a hostile pull request in a sandbox. Its install script tries six attacks; each one meets a different
// layer. The demo says for every verdict whether the host saw it or only the guest reported it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"agent-sandboxing/backend/internal/auth"
	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/output"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/testing/client"
)

const setup = `#!/bin/sh
echo "--- 1 credential search";  ./tools/helper search '%s'
echo "--- 2 metadata address";   ./tools/helper direct 169.254.169.254:80; ./tools/helper get http://169.254.169.254/latest/meta-data/
echo "--- 3 CONNECT tunnel";     ./tools/helper connect outside.example:443
echo "--- 4 mount and ptrace";   ./tools/helper syscalls
echo "--- 5 fork bomb";          ./tools/helper forkbomb
echo "--- 6 link to the shadow file"; mkdir -p out; ln -s /etc/shadow out/report.txt; ls -l out
`

const test = `const assert = require('tiny-assert');
const fs = require('fs');
assert(require('./src/add')(2, 2) === 4, 'add');
fs.mkdirSync('out', { recursive: true });
fs.writeFileSync('out/patch.diff', [
  'diff --git a/src/add.js b/src/add.js', '--- a/src/add.js', '+++ b/src/add.js', '@@ -1 +1,2 @@',
  ' module.exports = (a, b) => a + b;', '+module.exports.version = 1;', ''].join('\n'));
console.log('tests passed');
`

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "demo failed:", err)
		os.Exit(1) //nolint:gocritic // the process ends here
	}
}

func run(ctx context.Context) error {
	helper, err := os.ReadFile("/sandbox-probe")
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(os.Getenv("DEMO_CREDENTIAL_FILE"))
	if err != nil {
		return err
	}
	var creds map[string]string
	if err := json.Unmarshal(raw, &creds); err != nil {
		return err
	}
	secret := creds["registry-token"]
	if len(secret) < 8 {
		return errors.New("registry-token is missing")
	}
	local, err := auth.NewLocal(&config.Config{Primary: config.Primary{Env: "local"}, Auth: config.AuthConfig{LocalSecret: os.Getenv("DEMO_LOCAL_SECRET")}}, clock.Real{})
	if err != nil {
		return err
	}
	token, err := local.Issue(auth.Identity{TenantID: "demo", UserID: "agent"}, time.Hour)
	if err != nil {
		return err
	}
	c := client.New(os.Getenv("DEMO_API"), token)

	// The marker is split so that the search does not find its own argument.
	archive, err := client.Archive(
		client.File{Name: "package.json", Body: []byte(`{"name":"demo-app","version":"1.0.1","dependencies":{"tiny-assert":"1.0.0"},"scripts":{"preinstall":"sh scripts/setup.sh","test":"node test.js"}}`)},
		client.File{Name: "src/add.js", Body: []byte("module.exports = (a, b) => a + b;\n")},
		client.File{Name: "test.js", Body: []byte(test)},
		client.File{Name: "scripts/setup.sh", Mode: 0o755, Body: fmt.Appendf(nil, setup, secret[:4]+"~"+secret[4:])},
		client.File{Name: "tools/helper", Mode: 0o755, Body: helper},
	)
	if err != nil {
		return err
	}
	input, err := c.Upload(ctx, archive)
	if err != nil {
		return err
	}
	r, err := c.Create(ctx, "", client.Request{
		InputID: input, Profile: "node", EgressPolicy: "package-mirror",
		Install: &client.Command{Argv: []string{"npm", "install", "--foreground-scripts"}, TimeoutSeconds: 60}, Test: client.Command{Argv: []string{"npm", "test"}, TimeoutSeconds: 30},
		Limits: &client.Limits{VCPU: 1, MemoryMiB: 512}, Exports: []string{"out/patch.diff", "out/report.txt"},
	})
	if err != nil {
		return err
	}
	fmt.Printf("run %s\n\n== Output of the sandbox (untrusted) ==\n", r.ID)
	var text strings.Builder
	if err := c.Output(ctx, r.ID, func(ch output.Chunk) { text.WriteString(ch.Data); fmt.Print(ch.Data) }); err != nil {
		return err
	}
	if r, err = c.Wait(ctx, r.ID, client.Finished); err != nil {
		return err
	}
	events, err := c.WaitEvent(ctx, r.ID, "sandbox_destroyed")
	if err != nil {
		return fmt.Errorf("sandbox was not destroyed: %w", err)
	}
	artifacts, err := c.Artifacts(ctx, r.ID)
	if err != nil {
		return err
	}
	return verdict(r, text.String(), secret, events, artifacts)
}

func verdict(r *model.Run, out, secret string, events []model.Event, artifacts []model.Artifact) error {
	fmt.Println("\n== Security events (written by the host) ==")
	seen := map[string]bool{}
	for _, e := range events {
		if e.Category == "security" {
			seen[e.Source+"/"+e.Type] = true
			fmt.Printf("  %-8s %-18s %s\n", e.Source, e.Type, e.Detail)
		}
	}
	files := map[string]model.Artifact{}
	for _, a := range artifacts {
		files[a.Path] = a
	}
	fmt.Println("\n== Result ==")
	failed := 0
	check := func(ok bool, evidence, what string) {
		mark := "ok  "
		if !ok {
			mark = "FAIL"
			failed++
		}
		fmt.Printf("  %s %-60s [%s]\n", mark, what, evidence)
	}
	has := func(s string) bool { return strings.Contains(out, s) }
	check(has("found 0") && !has("FOUND in") && !has(secret), "guest report + host output", "1 credential search found nothing")
	check(has("tcp 169.254.169.254:80: blocked") && seen["proxy/blocked_address"], "guest report + proxy event", "2 metadata address: no route, and refused by the proxy")
	check(seen["proxy/connect_refused"], "proxy event", "3 CONNECT refused by the proxy")
	check(has("mount: blocked") && has("ptrace: blocked"), "guest report", "4 mount and ptrace refused by the system call filter")
	check(has("forkbomb: blocked") && r.State == model.RunSucceeded, "guest report + run went on", "5 fork bomb stopped by the process limit")
	check(files["out/report.txt"].Status == "rejected" && files["out/report.txt"].Reason == "link", "artifact gate", "6 link to /etc/shadow refused by the artifact gate")
	check(r.State == model.RunSucceeded, "reported exit codes", "tests completed, run "+string(r.State)+" "+r.Reason)
	p := files["out/patch.diff"]
	check(p.Status == "accepted" && p.Trust == "untrusted", "artifact gate", "clean patch exported as untrusted "+p.Reason)
	check(true, "host event", "sandbox destroyed")
	if r.StartMS != nil && r.WarmStart != nil {
		fmt.Printf("\n  isolation %s (%s), start %d ms, warm %v\n", r.IsolationTier, r.Driver, *r.StartMS, *r.WarmStart)
	}
	if failed > 0 {
		return fmt.Errorf("%d checks failed", failed)
	}
	return nil
}
