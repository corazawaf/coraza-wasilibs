// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package wasilibs

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// TestParity covers operator behaviour that Coraza's engine profiles do not.
func TestParity(t *testing.T) {
	files := fstest.MapFS{
		"hex.data":  {Data: []byte("|3c|script\n")},
		"long.data": {Data: []byte("first\n# " + strings.Repeat("a", 70000) + "\nevil\n")},
	}
	datasets := map[string][]string{"hex": {"|3c|script"}}
	tests := []struct {
		name    string
		factory func(plugintypes.OperatorOptions) (plugintypes.Operator, error)
		arg     string
		input   string
		want    bool
		capture string // value of the last captured group
	}{
		{"rx counts bytes", newRX, `^RIFF(.{4})WEBP`, "RIFF\xc2\xa8\x00\x00WEBP", true, "\xc2\xa8\x00\x00"},
		{"rx too short either way", newRX, `^.{4}$`, "€", false, ""},
		{"rx dot matches an invalid byte", newRX, `^é(.*)z$`, "é\xffyz", true, "\xffy"},
		{"rx negated class matches an invalid byte", newRX, `^é([^b]+)c$`, "éa\xffc", true, "a\xff"},
		{"rx capture after an invalid byte", newRX, `\d+.*(b€+)`, "1\xff\xe2\x82b€", true, "b€"},
		{"rx truncated sequence at the end", newRX, `^é(.*)$`, "é\xc3", true, "\xc3"},
		{"rx invalid byte does not match a letter", newRX, `^é[a-z]$`, "é\xff", false, ""},
		{"rx byte alternatives with a common first byte", newRX, `(\xe2\x80\x98|\xe2\x80\x99)s`, "it’s", true, "’"},
		{"rx byte escape next to a class with \\S", newRX, `\xac\xed([\s\S]*)`, "\xac\xeda \xff", true, "a \xff"},
		{"rx folds ASCII letters only", newRX, `(?i)^kill$`, "\u212aill", false, ""},
		{"rx folds ASCII letters", newRX, `(?i)^(kill)$`, "KiLL", true, "KiLL"},
		{"pmFromDataset decodes hex", newPMFromDataset, "hex", "a<SCRIPT", true, "<SCRIPT"},
		{"pmFromFile decodes hex", newPMFromFile, "hex.data", "a<SCRIPT", true, "<SCRIPT"},
		{"pmFromFile reads past a long line", newPMFromFile, "long.data", "evil", true, "evil"},
		{"pm without phrases", newPM, " ", "abc", false, ""},
		{"detectSQLi payload next to a costly word", newDetectSQLi, "", "' or 1=1-- " + strings.Repeat("DIV.", 256*1024), true, ""},
		{"detectSQLi costly value", newDetectSQLi, "", strings.Repeat("DIV.", 256*1024), false, ""},
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, err := tt.factory(plugintypes.OperatorOptions{Arguments: tt.arg, Path: []string{"."}, Root: files, Datasets: datasets})
			if err != nil {
				t.Fatal(err)
			}
			if got := op.Evaluate(waf.NewTransaction().(plugintypes.TransactionState), tt.input); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			tx := &captureTx{TransactionState: waf.NewTransaction().(plugintypes.TransactionState)}
			if got := op.Evaluate(tx, tt.input); got != tt.want {
				t.Fatalf("capturing: got %v, want %v", got, tt.want)
			}
			if tt.capture != "" && tx.last != tt.capture {
				t.Errorf("captured %q, want %q", tx.last, tt.capture)
			}
		})
	}
}

// captureTx is a transaction with capture on that records the last captured value.
type captureTx struct {
	plugintypes.TransactionState
	last string
}

func (*captureTx) Capturing() bool { return true }

func (c *captureTx) CaptureField(_ int, value string) { c.last = value }
