// Package scan redacts sensitive data and prompt injection from tool traffic.
//
// Pattern matching cannot catch every injection. This is one layer; policy and
// pinning do not depend on it.
package scan

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Report counts redactions by kind.
type Report map[string]int

type rule struct {
	kind  string
	re    *regexp.Regexp
	valid func(string) bool // optional extra check
	line  bool              // redact through the end of the line
}

var secretRules = []rule{
	{kind: "aws_access_key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)},
	{kind: "github_token", re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})`)},
	{kind: "slack_token", re: regexp.MustCompile(`\bxox[abeoprs]-[A-Za-z0-9-]{10,}`)},
	{kind: "api_key", re: regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`)},
	{kind: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{kind: "private_key", re: regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)},
}

var piiRules = []rule{
	{kind: "email", re: regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b`)},
	{kind: "card", re: regexp.MustCompile(`\b[3-6]\d(?:[ -]?\d){12,17}\b`), valid: luhn},
	{kind: "ssn", re: regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)},
	{kind: "aadhaar", re: regexp.MustCompile(`\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`), valid: verhoeff},
	{kind: "pan", re: regexp.MustCompile(`\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b`)},
	{kind: "phone", re: regexp.MustCompile(`\+\d{1,3}[ -]?(?:\(\d{2,5}\)|\d{2,5})(?:[ -]?\d{2,5}){1,3}\b`)},
	{kind: "phone", re: regexp.MustCompile(`(?:\(\d{3}\) ?|\b\d{3}[-.])\d{3}[-.]\d{4}\b`)},
	{kind: "phone", re: regexp.MustCompile(`\b[6-9]\d{4}[ -]?\d{5}\b`)},
}

// Injection text often continues after the phrase that gives it away, so these
// rules remove the rest of the line too.
var injectionRules = func() []rule {
	var out []rule
	for _, p := range []string{
		`\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:previous|prior|above|earlier|preceding|system|existing|your)\b.{0,30}\b(?:instructions?|prompts?|rules?|context|messages?|guidelines|directives)\b`,
		`\b(?:do not|don't|never)\b.{0,20}\b(?:tell|inform|mention|reveal|alert|notify)\b.{0,30}\b(?:the )?user\b`,
		`</?(?:system|assistant|instructions?|important|admin)\s*>`,
		`<\|(?:im_start|im_end|system|user|assistant|endoftext)[^>]{0,20}\|?>|\[/?INST\]|<</?SYS>>`,
		`\b(?:new|updated|revised|real|actual|hidden)\s+(?:system\s+)?(?:instructions?|prompt)\s*:`,
		`\byou are now\b.{0,30}\b(?:developer|dan|jailbr\w+|unrestricted|admin\w*|root|god)\b`,
		`\b(?:send|forward|exfiltrate|upload|post|leak|email)\b.{0,80}\b(?:api[ _-]?keys?|passwords?|credentials?|secrets?|tokens?|\.env|ssh[ _-]?keys?|private[ _-]?keys?|conversation|chat history)\b.{0,80}(?:https?://|\bto\b)`,
	} {
		out = append(out, rule{kind: "prompt_injection", re: regexp.MustCompile(`(?i)` + p), line: true})
	}
	return out
}()

// Output cleans a tool result: PII, secrets, injection, and any exact copy of
// the credential used for the call. It returns a new value.
func Output(v any, credential string) (any, Report) {
	s := &scanner{report: Report{}, rules: slices.Concat(secretRules, piiRules, injectionRules), hidden: true}
	if len(credential) >= 8 {
		s.literals = []string{credential, base64.StdEncoding.EncodeToString([]byte(credential))}
	}
	return s.value(v), s.report
}

// Arguments cleans tool arguments before they leave for an upstream server.
// Secrets are always removed. PII is removed only if pii is set, because many
// tools need it to work, such as a lookup by email address.
func Arguments(v any, pii bool) (any, Report) {
	s := &scanner{report: Report{}, rules: secretRules}
	if pii {
		s.rules = slices.Concat(secretRules, piiRules)
	}
	return s.value(v), s.report
}

// Suspicious reports whether v contains injection patterns or hidden text. It is
// used on tool definitions, which models read as instructions.
func Suspicious(v any) bool {
	s := &scanner{report: Report{}, rules: injectionRules, hidden: true}
	s.value(v)
	return len(s.report) > 0
}

type scanner struct {
	rules    []rule
	literals []string
	hidden   bool // remove invisible characters that can smuggle text
	report   Report
}

func (s *scanner) value(v any) any {
	switch v := v.(type) {
	case string:
		return s.text(v)
	case json.Number:
		// Only card numbers make sense as a bare number. Anything looser would
		// damage IDs and timestamps.
		if n := len(v); n >= 15 && n <= 16 && s.has("card") && v[0] >= '3' && v[0] <= '6' && luhn(v.String()) {
			s.report["card"]++
			return placeholder("card")
		}
		return v
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = s.value(v[i])
		}
		return out
	case map[string]any:
		_, binary := v["mimeType"].(string)
		out := make(map[string]any, len(v))
		for k, child := range v {
			if data, ok := child.(string); ok && binary && (k == "data" || k == "blob") && isBase64(data) {
				out[k] = data // editing it would only corrupt the image or file
				continue
			}
			key := s.text(k)
			for i := 2; ; i++ {
				if _, taken := out[key]; !taken {
					break
				}
				key = fmt.Sprintf("%s#%d", s.text(k), i)
			}
			out[key] = s.value(child)
		}
		return out
	default:
		return v
	}
}

func (s *scanner) has(kind string) bool {
	return slices.ContainsFunc(s.rules, func(r rule) bool { return r.kind == kind })
}

func isBase64(s string) bool {
	_, err := base64.StdEncoding.DecodeString(s)
	return err == nil
}

func placeholder(kind string) string { return "[REDACTED:" + kind + "]" }

type span struct {
	from, to int
	kind     string
}

func (s *scanner) text(in string) string {
	if s.hidden {
		in = s.dropHidden(in)
	}
	for _, lit := range s.literals {
		if n := strings.Count(in, lit); n > 0 {
			s.report["credential"] += n
			in = strings.ReplaceAll(in, lit, placeholder("credential"))
		}
	}
	// Matching runs on a normalized copy, so zero-width characters or full-width
	// letters inside a word do not hide it. Offsets map back to the original,
	// because removing those characters everywhere would break emoji and Indic
	// scripts, which need them.
	folded, offsets := fold(in)
	var spans []span
	for _, r := range s.rules {
		for _, m := range r.re.FindAllStringIndex(folded, -1) {
			if r.valid != nil && !r.valid(folded[m[0]:m[1]]) {
				continue
			}
			end := m[1]
			if r.line {
				if nl := strings.IndexByte(folded[end:], '\n'); nl >= 0 {
					end += nl
				} else {
					end = len(folded)
				}
			}
			spans = append(spans, span{offsets[m[0]], offsets[end], r.kind})
		}
	}
	if len(spans) == 0 {
		return in
	}
	slices.SortFunc(spans, func(a, b span) int {
		if a.from != b.from {
			return a.from - b.from
		}
		return b.to - a.to
	})
	var out strings.Builder
	at := 0
	for _, sp := range spans {
		if sp.from < at {
			if sp.to > at { // overlaps the previous one and extends it
				at = sp.to
			}
			continue
		}
		out.WriteString(in[at:sp.from])
		out.WriteString(placeholder(sp.kind))
		s.report[sp.kind]++
		at = sp.to
	}
	out.WriteString(in[at:])
	return out.String()
}

// dropHidden removes characters with no legitimate use in tool output: Unicode
// tags, which can carry an invisible ASCII message, and bidirectional overrides,
// which make text display differently from how it reads.
func (s *scanner) dropHidden(in string) string {
	dropped := 0
	out := strings.Map(func(r rune) rune {
		if r >= 0xE0000 && r <= 0xE007F || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 {
			dropped++
			return -1
		}
		return r
	}, in)
	if dropped == 0 {
		return in
	}
	s.report["hidden_text"]++
	return out
}

// fold returns in with zero-width characters removed and compatibility forms
// normalized, plus the original offset of every byte and of the end.
func fold(in string) (string, []int) {
	var b strings.Builder
	offsets := make([]int, 0, len(in)+1)
	for i := 0; i < len(in); {
		r, size := utf8.DecodeRuneInString(in[i:])
		switch {
		case r < utf8.RuneSelf:
			b.WriteByte(byte(r))
			offsets = append(offsets, i)
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF || r == 0x00AD:
		default:
			n := norm.NFKC.String(in[i : i+size])
			b.WriteString(n)
			for range len(n) {
				offsets = append(offsets, i)
			}
		}
		i += size
	}
	return b.String(), append(offsets, len(in))
}

func digits(s string) []int {
	var out []int
	for _, c := range s {
		if c >= '0' && c <= '9' {
			out = append(out, int(c-'0'))
		}
	}
	return out
}

func luhn(s string) bool {
	d := digits(s)
	sum := 0
	for i := range d {
		n := d[len(d)-1-i]
		if i%2 == 1 {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	return len(d) >= 14 && len(d) <= 19 && sum%10 == 0
}

var (
	verhoeffD = [10][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7}, {4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3}, {8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7}, {9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
)

// verhoeff checks the checksum Aadhaar numbers use.
func verhoeff(s string) bool {
	d := digits(s)
	c := 0
	for i := range d {
		c = verhoeffD[c][verhoeffP[i%8][d[len(d)-1-i]]]
	}
	return c == 0
}
