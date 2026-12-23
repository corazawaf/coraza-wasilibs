// Copyright 2023 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package wasilibs

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	ahocorasick "github.com/wasilibs/go-aho-corasick"
)

type pm struct {
	matcher ahocorasick.AhoCorasick
	// minLen is the length of the shortest pattern. If the input is shorter
	// than this, no pattern can match and we skip the Aho-Corasick automaton.
	minLen int
}

var _ plugintypes.Operator = (*pm)(nil)

func newPM(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := options.Arguments

	dict := pmPatterns(pmDict(data))
	builder := ahocorasick.NewAhoCorasickBuilder(ahocorasick.Opts{
		AsciiCaseInsensitive: true,
		MatchOnlyWholeWords:  false,
		MatchKind:            ahocorasick.LeftMostLongestMatch,
		DFA:                  true,
	})

	m, _ := memoizeDo(options.Memoizer, memoizeKey("pm", dict...), func() (ahocorasick.AhoCorasick, error) { return builder.Build(dict), nil })
	return &pm{matcher: m, minLen: minPatternLen(dict)}, nil
}

// pmDict splits the argument into phrases, separated by runs of white space
// outside |hex| parts, and decodes the hex parts (see decodeHexContent).
func pmDict(data string) []string {
	return decodeHexContent(data, true)
}

func (o *pm) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if len(value) < o.minLen {
		return false
	}
	return pmEvaluate(o.matcher, tx, value)
}

// pmPatterns returns each phrase as written, plus its lower-cased form when the
// phrase has a non-ASCII byte (the matcher folds only ASCII letters).
func pmPatterns(phrases []string) []string {
	patterns := make([]string, 0, len(phrases))
	for _, p := range phrases {
		patterns = append(patterns, p)
		// strings.ToLower turns an invalid byte into U+FFFD, a phrase nobody wrote.
		if lower := strings.ToLower(p); lower != p && !isASCII(p) && utf8.ValidString(p) {
			patterns = append(patterns, lower)
		}
	}
	return patterns
}

// minPatternLen returns the length of the shortest pattern.
// If any pattern is empty it returns 0 immediately, disabling short-circuiting:
// an empty pattern matches every input, so no input can be safely skipped.
// If there are no patterns, it returns 0.
func minPatternLen(patterns []string) int {
	min := 0
	for _, p := range patterns {
		if len(p) == 0 {
			return 0
		}
		if min == 0 || len(p) < min {
			min = len(p)
		}
	}
	return min
}

func pmEvaluate(matcher ahocorasick.AhoCorasick, tx plugintypes.TransactionState, value string) bool {
	matches := matcher.FindN(value, 1)
	if len(matches) == 0 {
		return false
	}
	// Only the first phrase is captured, as TX.0. TX.1 to TX.9 belong to @rx groups.
	tx.CaptureField(0, value[matches[0].Start():matches[0].End()])
	return true
}

func trimASCIISpace(s string) string { return strings.Trim(s, " \t\n\v\f\r") }

func newPMFromDataset(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := options.Arguments
	dataset, ok := options.Datasets[data]
	if !ok {
		return nil, fmt.Errorf("dataset %q not found", data)
	}
	// Decode into a new slice: the dataset is shared with other rules and
	// with @ipMatchFromDataset, and must not be decoded twice.
	phrases := make([]string, 0, len(dataset))
	for _, e := range dataset {
		if p := trimASCIISpace(decodeHexPhrase(e)); p != "" {
			phrases = append(phrases, p)
		}
	}
	// Add the lower-cased form of non-ASCII phrases, as @pm and @pmFromFile
	// do: the matcher folds only ASCII letters.
	phrases = pmPatterns(phrases)
	builder := ahocorasick.NewAhoCorasickBuilder(ahocorasick.Opts{
		AsciiCaseInsensitive: true,
		MatchOnlyWholeWords:  false,
		MatchKind:            ahocorasick.LeftMostLongestMatch,
		DFA:                  true,
	})

	// Key by the dataset's decoded content, not its name: the cache is shared
	// by every WAF in the process, and two WAFs can define the same name with
	// different entries (GHSA-wc2q-x24m-8c5f).
	m, _ := memoizeDo(options.Memoizer, memoizeKey("pmFromDataset", phrases...), func() (ahocorasick.AhoCorasick, error) { return builder.Build(phrases), nil })

	return &pm{matcher: m, minLen: minPatternLen(phrases)}, nil
}

func newPMFromFile(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	filepath := options.Arguments

	data, err := loadFromFile(filepath, options.Path, options.Root)
	if err != nil {
		return nil, err
	}

	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, len(data)+1)
	for sc.Scan() {
		// Decode first, then trim and skip comments, as ModSecurity v2 does:
		// a line that decodes to white space alone adds no phrase.
		l := decodeHexPhrase(sc.Text())
		l = trimASCIISpace(l)
		if len(l) == 0 {
			continue
		}
		if l[0] == '#' {
			continue
		}
		lines = append(lines, l)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	lines = pmPatterns(lines)

	builder := ahocorasick.NewAhoCorasickBuilder(ahocorasick.Opts{
		AsciiCaseInsensitive: true,
		MatchOnlyWholeWords:  false,
		MatchKind:            ahocorasick.LeftMostLongestMatch,
		DFA:                  false,
	})

	// Key by the file's content, not its path: the cache is shared by every
	// WAF in the process, and two WAFs can load the same path from different
	// root filesystems (GHSA-wc2q-x24m-8c5f).
	m, _ := memoizeDo(options.Memoizer, memoizeKey("pmFromFile", lines...), func() (ahocorasick.AhoCorasick, error) { return builder.Build(lines), nil })

	return &pm{matcher: m, minLen: minPatternLen(lines)}, nil
}

var errEmptyPaths = errors.New("empty paths")

func loadFromFile(filepath string, paths []string, root fs.FS) ([]byte, error) {
	if path.IsAbs(filepath) {
		return fs.ReadFile(root, filepath)
	}

	if len(paths) == 0 {
		return nil, errEmptyPaths
	}

	// handling files by operators is hard because we must know the paths where we can
	// search, for example, the policy path or the binary path...
	// CRS stores the .data files in the same directory as the directives
	var (
		content []byte
		err     error
	)

	for _, p := range paths {
		absFilepath := path.Join(p, filepath)
		content, err = fs.ReadFile(root, absFilepath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			} else {
				return nil, err
			}
		}

		return content, nil
	}

	return nil, err
}

// RegisterPM registers the pm operator using a WASI implementation instead of Go.
func RegisterPM() {
	plugins.RegisterOperator("pm", newPM)
	plugins.RegisterOperator("pmFromFile", newPMFromFile)
	plugins.RegisterOperator("pmFromDataset", newPMFromDataset)
}
