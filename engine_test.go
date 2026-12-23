// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package wasilibs

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	corazatesting "github.com/corazawaf/coraza/v3/testing"
	_ "github.com/corazawaf/coraza/v3/testing/engine"
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// TestCorazaEngine runs the engine profiles of the Coraza version in go.mod with every
// wasilibs operator registered, so an operator that falls behind Coraza fails here when
// the dependency is bumped.
func TestCorazaEngine(t *testing.T) {
	Register()
	RegisterPM()
	RegisterSQLi()

	dir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/corazawaf/coraza/v3").Output()
	if err != nil {
		t.Fatal(err)
	}
	root := os.DirFS(filepath.Join(strings.TrimSpace(string(dir)), "testing", "testdata"))

	if len(profile.Profiles) == 0 {
		t.Fatal("no Coraza profiles found")
	}
	for _, p := range profile.Profiles {
		t.Run(p.Meta.Name, func(t *testing.T) {
			for _, pt := range p.Tests {
				for _, stage := range pt.Stages {
					t.Run(pt.Title, func(t *testing.T) {
						waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectives(p.Rules))
						if err != nil {
							t.Fatal(err)
						}
						runStage(t, corazatesting.NewTest(pt.Title, waf), stage.Stage)
					})
				}
			}
		})
	}
}

// runStage mirrors testList and TestEngine of Coraza's testing package.
func runStage(t *testing.T, test *corazatesting.Test, stage profile.SubStage) {
	t.Helper()
	in, out := stage.Input, stage.Output
	test.ExpectedOutput = out
	if in.URI != "" {
		test.RequestURI = in.URI
	}
	if in.Method != "" {
		test.RequestMethod = in.Method
	}
	if in.Version != "" {
		test.RequestProtocol = in.Version
	}
	if in.Headers != nil {
		test.RequestHeaders = in.Headers
	}
	if out.Headers != nil {
		test.ResponseHeaders = out.Headers
	}
	test.ResponseCode = 200
	test.ResponseProtocol = "HTTP/1.1"
	test.ServerAddress = in.DestAddr
	test.ServerPort = in.Port
	if in.StopMagic {
		test.DisableMagic()
	}
	for _, err := range []error{
		test.SetEncodedRequest(in.EncodedRequest),
		test.SetRawRequest(in.RawRequest),
		test.SetRequestBody(in.Data),
		test.SetResponseBody(out.Data),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := test.RunPhases(); err != nil {
		t.Error(err)
	}
	for _, e := range append(test.OutputErrors(), test.OutputInterruptionErrors()...) {
		t.Error(e)
	}
}
