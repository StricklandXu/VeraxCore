// Package reviewdisplay prepares local review data for HTTP responses.
package reviewdisplay

import (
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

func ValidTaskID(id string) bool {
	return id != "" && len(id) <= 128 && utf8.ValidString(id) && strings.IndexFunc(id, func(r rune) bool {
		return r == '/' || r == '\\' || unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}

func EvidenceFilename(original string) string {
	name := path.Base(strings.ReplaceAll(original, `\`, "/"))
	if name == "." || name == "/" {
		return ""
	}
	return name
}

const absolutePathStart = `(?:[a-z]:[/\\]|\\\\|file:/+|/)`

var (
	// os.PathError places the path between its operation and the final system error.
	pathErrorText    = regexp.MustCompile(`(?im)(\b(?:GetFileAttributesEx|FindFirstFile|CreateFile|lstat|stat|open|read) )` + absolutePathStart + `[^\r\n]*: `)
	absolutePathText = regexp.MustCompile(`(?im)(^|[\s"'(=,>\[【“：])` + absolutePathStart + `[^\r\n"'<>]*`)
)

func HideAbsolutePaths(text string) string {
	text = pathErrorText.ReplaceAllString(text, `${1}[路径已隐藏]: `)
	var safe strings.Builder
	for {
		match := absolutePathText.FindStringSubmatchIndex(text)
		if match == nil {
			safe.WriteString(text)
			return safe.String()
		}
		start := match[3]
		safe.WriteString(text[:start])
		if keepDemoRequestTarget(text[:start], text[start:]) {
			safe.WriteString("/debug")
			text = text[start+len("/debug"):]
			continue
		}
		safe.WriteString("[路径已隐藏]")
		text = text[match[1]:]
	}
}

// The saved P5 HTTP reason includes the public demo route as a request target.
func keepDemoRequestTarget(prefix, tail string) bool {
	if prefix != "GET " && !strings.HasSuffix(prefix, " GET ") {
		return false
	}
	rest, ok := strings.CutPrefix(tail, "/debug")
	next, _ := utf8.DecodeRuneInString(rest)
	return ok && (rest == "" || unicode.IsSpace(next) || next == '。')
}
