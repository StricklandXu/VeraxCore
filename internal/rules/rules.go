// Package rules loads configuration and maps asset types to check profiles.
package rules

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"veraxcore/internal/model"
)

type Config struct {
	Profiles []model.Profile `json:"profiles"`
}

func Load(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open rules: %w", err)
	}
	defer file.Close()
	var config Config
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("decode rules: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Config{}, fmt.Errorf("rules must contain exactly one JSON object")
	}
	if err := Validate(config); err != nil {
		return Config{}, err
	}
	base, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return Config{}, err
	}
	for i := range config.Profiles {
		for j, template := range config.Profiles[i].Nuclei.Templates {
			if !filepath.IsAbs(template) {
				template = filepath.Join(base, template)
			}
			config.Profiles[i].Nuclei.Templates[j] = filepath.Clean(template)
		}
	}
	return config, nil
}

func Select(config Config, assetType string) (model.Profile, error) {
	for _, profile := range config.Profiles {
		if profile.AssetType == assetType {
			return profile, nil
		}
	}
	return model.Profile{}, fmt.Errorf("no rule profile for asset type %q", assetType)
}

func Validate(config Config) error {
	if len(config.Profiles) == 0 {
		return fmt.Errorf("at least one rule profile is required")
	}
	assets := make(map[string]bool) // Sets are internal validation details, not business payloads.
	for _, profile := range config.Profiles {
		if strings.TrimSpace(profile.AssetType) == "" || assets[profile.AssetType] {
			return fmt.Errorf("asset types must be nonempty and unique")
		}
		assets[profile.AssetType] = true
		ports := make(map[int]bool)
		for _, port := range profile.Nmap.Ports {
			if port < 1 || port > 65535 || ports[port] {
				return fmt.Errorf("invalid or duplicate TCP port %d", port)
			}
			ports[port] = true
		}
		if len(ports) == 0 || len(profile.Checks) == 0 || len(profile.Nuclei.Templates) == 0 || len(profile.Nuclei.Tags) == 0 {
			return fmt.Errorf("profile %q requires ports, templates, tags and checks", profile.AssetType)
		}
		for _, value := range append(append([]string(nil), profile.Nuclei.Templates...), profile.Nuclei.Tags...) {
			if strings.TrimSpace(value) == "" || strings.Contains(value, ",") {
				return fmt.Errorf("template paths and tags must be nonempty and contain no commas")
			}
		}
		ids := make(map[string]bool)
		templateIDs := make(map[string]bool)
		for _, rule := range profile.Checks {
			if strings.TrimSpace(rule.ID) == "" || strings.TrimSpace(rule.Name) == "" || ids[rule.ID] {
				return fmt.Errorf("check IDs and names must be nonempty; IDs must be unique")
			}
			ids[rule.ID] = true
			switch rule.Kind {
			case model.PortClosed:
				if !ports[rule.Port] || rule.TemplateID != "" {
					return fmt.Errorf("port check %q must reference a configured port", rule.ID)
				}
			case model.TemplateNotMatched:
				if strings.TrimSpace(rule.TemplateID) == "" || strings.Contains(rule.TemplateID, ",") || rule.Port != 0 {
					return fmt.Errorf("template check %q requires a template ID", rule.ID)
				}
				templateIDs[rule.TemplateID] = true
			default:
				return fmt.Errorf("unsupported check kind %q", rule.Kind)
			}
		}
		if len(templateIDs) == 0 {
			return fmt.Errorf("profile %q requires a template check", profile.AssetType)
		}
	}
	return nil
}
