// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.rule.regex_multiline

package wasilibs

import (
	"fmt"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestRx(t *testing.T) {
	tests := []struct {
		pattern   string
		input     string
		want      bool
		prefilter bool
	}{
		{
			pattern: "som(.*)ta",
			input:   "somedata",
			want:    true,
		},
		{
			pattern: "som(.*)ta",
			input:   "notdata",
			want:    false,
		},
		{
			pattern: "ハロー",
			input:   "ハローワールド",
			want:    true,
		},
		{
			pattern: "ハロー",
			input:   "グッバイワールド",
			want:    false,
		},
		{
			pattern: `\xac\xed\x00\x05`,
			input:   "\xac\xed\x00\x05t\x00\x04test",
			want:    true,
		},
		{
			pattern: `\xac\xed\x00\x05`,
			input:   "\xac\xed\x00t\x00\x04test",
			want:    false,
		},
		{
			// Requires dotall
			pattern: `hello.*world`,
			input:   "hello\nworld",
			want:    true,
		},
		{
			// Byte patterns get the same dotall flag
			pattern: `hello.*world[\xa0]?`,
			input:   "hello\nworld",
			want:    true,
		},
		{
			pattern: `\xff\xd8.*<\?php`,
			input:   "\xff\xd8\n<?php",
			want:    true,
		},
		{
			// A pattern can still turn dotall off
			pattern: `(?-s)hello.*world[\xa0]?`,
			input:   "hello\nworld",
			want:    false,
		},
		{
			// Requires multiline disabled by default
			pattern: `^hello.*world`,
			input:   "test\nhello\nworld",
			want:    false,
		},
		{
			// The same for byte patterns
			pattern: `^hello.*world[\xa0]?`,
			input:   "test\nhello\nworld",
			want:    false,
		},
		{
			// Makes sure multiline can be enabled by the user
			pattern: `(?m)^hello.*world`,
			input:   "test\nhello\nworld",
			want:    true,
		},
		{
			// Makes sure, (?s) passed by the user does not
			// break the regex.
			pattern: `(?s)hello.*world`,
			input:   "hello\nworld",
			want:    true,
		},
		{
			// Make sure user flags are also applied
			pattern: `(?i)hello.*world`,
			input:   "testHELLO\nworld",
			want:    true,
		},
		{
			// The so called DOLLAR_ENDONLY modifier in PCRE2 is meant to tweak the meaning of dollar '$'
			// so that it matches only at the very end of the string (see: https://www.pcre.org/current/doc/html/pcre2pattern.html#SEC6)
			// It seems that re2 already behaves like that by default.
			pattern: `123$`,
			input:   "123\n",
			want:    false,
		},
		{
			// Dollar endonly match
			pattern: `123$`,
			input:   "test123",
			want:    true,
		},
		// Prefilter regressions (coraza#1724): an anchor does not make the
		// nearest extracted literal a prefix or suffix. Without (?m), CRS
		// rule 933110's pattern used to require HasSuffix(".ph") and skip
		// "shell.php".
		{
			pattern:   `.*\.ph(?:p\d*|tml|ar|ps|t|pt)\.*$`,
			input:     "shell.php",
			want:      true,
			prefilter: true,
		},
		{
			pattern:   `.*\.ph(?:p\d*|tml|ar|ps|t|pt)\.*$`,
			input:     "safe.jpg",
			want:      false,
			prefilter: true,
		},
		{
			pattern:   `^(?:a|.)bc.*$`,
			input:     "xbc",
			want:      true,
			prefilter: true,
		},
		{
			pattern:   `^(?:a|.)bc.*$`,
			input:     "xyz",
			want:      false,
			prefilter: true,
		},
	}

	for _, tc := range tests {
		tt := tc
		t.Run(fmt.Sprintf("%s/%s/prefilter=%v", tt.pattern, tt.input, tt.prefilter), func(t *testing.T) {
			opts := plugintypes.OperatorOptions{
				Arguments:          tt.pattern,
				RxPreFilterEnabled: tt.prefilter,
			}
			rx, err := newRX(opts)
			if err != nil {
				t.Fatal(err)
			}
			waf, err := coraza.NewWAF(coraza.NewWAFConfig())
			if err != nil {
				t.Error(err)
			}
			tx := waf.NewTransaction()
			res := rx.Evaluate(tx.(plugintypes.TransactionState), tt.input)
			if res != tt.want {
				t.Errorf("want %v, got %v", tt.want, res)
			}
		})
	}
}
