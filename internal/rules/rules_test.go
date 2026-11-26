package rules_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"veraxcore/internal/model"
	"veraxcore/internal/rules"
)

func validConfig() rules.Config {
	profile := model.Profile{AssetType: "web", Checks: []model.CheckRule{
		{ID: "port", Name: "Port closed", Kind: model.PortClosed, Port: 3306},
		{ID: "debug", Name: "Debug hidden", Kind: model.TemplateNotMatched, TemplateID: "demo-debug"},
	}}
	profile.Nmap.Ports = []int{3306}
	profile.Nuclei.Templates = []string{"../templates/demo.yaml"}
	profile.Nuclei.Tags = []string{"demo"}
	return rules.Config{Profiles: []model.Profile{profile}}
}

func writeConfig(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func encodeConfig(t *testing.T, config rules.Config) []byte {
	t.Helper()
	content, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func TestLoadResolvesTemplatesRelativeToConfigAndSelectsProfile(t *testing.T) {
	config := validConfig()
	absoluteTemplate := filepath.Join(t.TempDir(), "absolute.yaml")
	config.Profiles[0].Nuclei.Templates = append(config.Profiles[0].Nuclei.Templates, absoluteTemplate)
	path := writeConfig(t, encodeConfig(t, config))
	loaded, err := rules.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := rules.Select(loaded, "web")
	if err != nil {
		t.Fatal(err)
	}
	wantRelative := filepath.Clean(filepath.Join(filepath.Dir(path), "../templates/demo.yaml"))
	if profile.AssetType != "web" || len(profile.Checks) != 2 || len(profile.Nuclei.Templates) != 2 || profile.Nuclei.Templates[0] != wantRelative || profile.Nuclei.Templates[1] != absoluteTemplate {
		t.Fatalf("loaded profile: %+v", profile)
	}
	if _, err := rules.Select(loaded, "database"); err == nil {
		t.Fatal("selected an unconfigured asset type")
	}
}

func TestLoadRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	valid := string(encodeConfig(t, validConfig()))
	cases := map[string]string{
		"unknown root field":    strings.Replace(valid, `"profiles":`, `"typo":true,"profiles":`, 1),
		"unknown nested field":  strings.Replace(valid, `"asset_type":`, `"asset_typo":"web","asset_type":`, 1),
		"second object":         valid + ` {}`,
		"trailing invalid data": valid + ` broken`,
		"malformed JSON":        `{"profiles":[`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := rules.Load(writeConfig(t, []byte(content))); err == nil {
				t.Fatalf("accepted invalid configuration: %s", content)
			}
		})
	}
	if _, err := rules.Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing configuration did not fail")
	}
}

func TestLoadRejectsInvalidProfiles(t *testing.T) {
	cases := []struct {
		name   string
		change func(*rules.Config)
	}{
		{"no profiles", func(c *rules.Config) { c.Profiles = nil }},
		{"duplicate asset type", func(c *rules.Config) { c.Profiles = append(c.Profiles, c.Profiles[0]) }},
		{"empty asset type", func(c *rules.Config) { c.Profiles[0].AssetType = " " }},
		{"no ports", func(c *rules.Config) { c.Profiles[0].Nmap.Ports = nil }},
		{"invalid port", func(c *rules.Config) { c.Profiles[0].Nmap.Ports = []int{65536} }},
		{"duplicate port", func(c *rules.Config) { c.Profiles[0].Nmap.Ports = []int{3306, 3306} }},
		{"no templates", func(c *rules.Config) { c.Profiles[0].Nuclei.Templates = nil }},
		{"no tags", func(c *rules.Config) { c.Profiles[0].Nuclei.Tags = nil }},
		{"ambiguous template path", func(c *rules.Config) { c.Profiles[0].Nuclei.Templates = []string{"one,two.yaml"} }},
		{"empty tag", func(c *rules.Config) { c.Profiles[0].Nuclei.Tags = []string{" "} }},
		{"no checks", func(c *rules.Config) { c.Profiles[0].Checks = nil }},
		{"duplicate check ID", func(c *rules.Config) { c.Profiles[0].Checks[1].ID = "port" }},
		{"empty check name", func(c *rules.Config) { c.Profiles[0].Checks[0].Name = "" }},
		{"unconfigured check port", func(c *rules.Config) { c.Profiles[0].Checks[0].Port = 8080 }},
		{"unsupported check", func(c *rules.Config) { c.Profiles[0].Checks[0].Kind = "unsupported" }},
		{"missing template ID", func(c *rules.Config) { c.Profiles[0].Checks[1].TemplateID = "" }},
		{"ambiguous template ID", func(c *rules.Config) { c.Profiles[0].Checks[1].TemplateID = "one,two" }},
		{"template check with port", func(c *rules.Config) { c.Profiles[0].Checks[1].Port = 3306 }},
		{"no template check", func(c *rules.Config) { c.Profiles[0].Checks = c.Profiles[0].Checks[:1] }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := validConfig()
			tc.change(&config)
			if _, err := rules.Load(writeConfig(t, encodeConfig(t, config))); err == nil {
				t.Fatal("accepted an invalid profile")
			}
		})
	}
}
