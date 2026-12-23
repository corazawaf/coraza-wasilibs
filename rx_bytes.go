// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package wasilibs

import (
	"regexp/syntax"
	"unicode"
	"unicode/utf8"
)

// countsMultibyte reports whether expr counts characters with an atom that
// matches any character, such as . or [^x] (outside a * or + loop), and
// names no non-ASCII character itself. Such an expression sees a multi-byte
// sequence as one atom, where a byte matcher sees several.
func countsMultibyte(expr string) bool {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return false
	}
	counted, named := false, false
	var walk func(re *syntax.Regexp, loop bool)
	walk = func(re *syntax.Regexp, loop bool) {
		switch re.Op {
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			counted = counted || !loop
		case syntax.OpCharClass:
			switch last := re.Rune[len(re.Rune)-1]; {
			case last == unicode.MaxRune:
				counted = counted || !loop
			case last >= utf8.RuneSelf:
				named = true
			}
		case syntax.OpLiteral:
			for _, r := range re.Rune {
				named = named || r >= utf8.RuneSelf
			}
		}
		inLoop := re.Op == syntax.OpStar || re.Op == syntax.OpPlus
		for _, sub := range re.Sub {
			walk(sub, inLoop)
		}
	}
	walk(re, false)
	return counted && !named
}

// bytesAsRunes returns s with every byte as the code point of the same number.
func bytesAsRunes(s string) string {
	r := make([]rune, len(s))
	for i := 0; i < len(s); i++ {
		r[i] = rune(s[i])
	}
	return string(r)
}

// runesAsBytes undoes bytesAsRunes.
func runesAsBytes(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		b = append(b, byte(r))
	}
	return string(b)
}

// replaceInvalidUTF8 returns s with every byte that is not part of valid UTF-8 as
// U+FFFD. Go's regexp reads such a byte as U+FFFD, which . and negated classes match,
// but RE2 does not. The rewrite gives both the same result.
func replaceInvalidUTF8(s string) string {
	n := len(s)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			n += 2
		}
		i += size
	}
	b := make([]byte, 0, n)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		b = utf8.AppendRune(b, r)
		i += size
	}
	return string(b)
}

// originalOffset returns the offset in s of offset off in replaceInvalidUTF8(s).
func originalOffset(s string, off int) int {
	i := 0
	for n := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if n += utf8.RuneLen(r); n > off {
			return i
		}
		i += size
	}
	return i
}
