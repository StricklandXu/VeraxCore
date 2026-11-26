package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"veraxcore/internal/jsoncheck"
	"veraxcore/internal/threatrun"
)

type sample struct {
	Database string `json:"database"`
	TaskID   string `json:"task_id"`
	Outcome  string `json:"outcome"`
}

type fileDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func readManifest(path string) ([]sample, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := jsoncheck.CheckLowercaseKeys(raw); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	var manifest struct {
		Cases []sample `json:"cases"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("manifest must contain one JSON object")
	}
	if len(manifest.Cases) == 0 {
		return nil, fmt.Errorf("manifest requires at least one case")
	}
	seen := make(map[[2]string]bool)
	for i, item := range manifest.Cases {
		if strings.TrimSpace(item.Database) == "" || strings.TrimSpace(item.TaskID) == "" || strings.TrimSpace(item.Outcome) == "" {
			return nil, fmt.Errorf("manifest case %d requires database, task_id and outcome", i+1)
		}
		database, err := filepath.Abs(item.Database)
		if err != nil {
			return nil, err
		}
		key := [2]string{database, item.TaskID}
		if seen[key] {
			return nil, fmt.Errorf("manifest case %d repeats database %q and task %q", i+1, item.Database, item.TaskID)
		}
		seen[key] = true
	}
	return manifest.Cases, nil
}

func loadSource(ctx context.Context, item sample) (threatrun.RunRecord, error) {
	store, err := threatrun.OpenReadOnlyStore(ctx, item.Database)
	if err != nil {
		return threatrun.RunRecord{}, err
	}
	defer store.Close()
	return store.Get(ctx, item.TaskID)
}

// inventory includes the referenced originals and the adjacent fixture and replay files.
func inventory(ctx context.Context, samples []sample) ([]string, []fileDigest, error) {
	paths := make(map[string]bool)
	dirs := make(map[string]bool)
	for _, item := range samples {
		paths[filepath.Clean(item.Database)] = true
		archived, err := loadSource(ctx, item)
		if err != nil {
			return nil, nil, fmt.Errorf("inventory %s in %s: %w", item.TaskID, item.Database, err)
		}
		for _, step := range archived.Steps {
			for _, ref := range step.Evidence {
				paths[filepath.Clean(ref.Path)] = true
				dirs[filepath.Dir(ref.Path)] = true
			}
		}
	}
	for dir := range dirs {
		files, err := os.ReadDir(dir)
		if err != nil {
			return nil, nil, err
		}
		for _, file := range files {
			if !file.IsDir() {
				paths[filepath.Join(dir, file.Name())] = true
			}
		}
	}
	ordered := make([]string, 0, len(paths))
	for path := range paths {
		ordered = append(ordered, path)
	}
	slices.Sort(ordered)
	digests, err := hashFiles(ordered)
	return ordered, digests, err
}

func hashFiles(paths []string) ([]fileDigest, error) {
	result := make([]fileDigest, 0, len(paths))
	for _, path := range paths {
		digest, err := hashFile(path)
		if err != nil {
			return result, fmt.Errorf("hash input %s: %w", path, err)
		}
		result = append(result, digest)
	}
	return result, nil
}

func hashFile(path string) (fileDigest, error) {
	info, err := os.Stat(path)
	if err != nil {
		return fileDigest{}, err
	}
	if !info.Mode().IsRegular() {
		return fileDigest{}, fmt.Errorf("not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return fileDigest{}, err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return fileDigest{}, err
	}
	return fileDigest{Path: filepath.ToSlash(path), SHA256: fmt.Sprintf("%x", hash.Sum(nil))}, nil
}
