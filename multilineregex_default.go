// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.rule.regex_multiline

package wasilibs

// By default ^ and $ in @rx match only at the start and end of the value, as in Coraza
// v3.9.0 and ModSecurity v2. A pattern that needs them per line writes (?m) itself.
var shouldNotUseMultilineRegexesOperatorByDefault = true
