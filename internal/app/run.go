// Package app orchestrates the workflow through replaceable module boundaries.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"veraxcore/internal/check"
	"veraxcore/internal/model"
	"veraxcore/internal/repository"
)

type PortScanner interface {
	Scan(context.Context, model.Target, model.Profile) model.PortScan
}

type VulnerabilityScanner interface {
	Scan(context.Context, model.Target, model.Profile) model.VulnerabilityScan
}

type Runner struct {
	Ports           PortScanner
	Vulnerabilities VulnerabilityScanner
	Repository      repository.Repository
}

func ParseTarget(rawURL, assetType string) (model.Target, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return model.Target{}, fmt.Errorf("invalid target URL: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.Opaque != "" {
		return model.Target{}, fmt.Errorf("target must be an HTTP(S) URL without credentials or a fragment")
	}
	host := parsed.Hostname()
	if strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n\x00,/") {
		return model.Target{}, fmt.Errorf("invalid target hostname")
	}
	if parsed.Port() != "" {
		port, err := strconv.Atoi(parsed.Port())
		if err != nil || port < 1 || port > 65535 {
			return model.Target{}, fmt.Errorf("target port must be between 1 and 65535")
		}
	}
	if strings.TrimSpace(assetType) == "" {
		return model.Target{}, fmt.Errorf("asset type is required")
	}
	return model.Target{URL: parsed.String(), Host: host, AssetType: assetType}, nil
}

func (runner Runner) Run(ctx context.Context, target model.Target, profile model.Profile) (model.Report, error) {
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return model.Report{}, err
	}
	report := model.Report{ID: hex.EncodeToString(randomID[:]), Target: target, StartedAt: time.Now().UTC()}
	// A failed scan produces a structured execution record; independent work continues.
	report.Nmap = runner.Ports.Scan(ctx, target, profile)
	report.Nuclei = runner.Vulnerabilities.Scan(ctx, target, profile)
	report.Checks = check.Evaluate(profile, report.Nmap, report.Nuclei)
	report.Status = "completed"
	if report.Nmap.Execution.Status != model.ExecutionSuccess || report.Nuclei.Execution.Status != model.ExecutionSuccess {
		report.Status = "partial"
	}
	report.FinishedAt = time.Now().UTC()
	// Persist cancellation/failure evidence even after the scan context is canceled.
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := runner.Repository.Save(saveCtx, report); err != nil {
		return report, fmt.Errorf("persist report: %w", err)
	}
	return report, nil
}
