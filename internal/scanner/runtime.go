package scanner

import (
	"os"
	"path/filepath"
	"runtime"
)

// PrepareNucleiEnvironment keeps all tool-specific state in the supplied root.
// It neither changes this process's environment nor reads the user's keys/config.
func PrepareNucleiEnvironment(root string) ([]string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	for _, directory := range []string{"config", "cache", "home"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0755); err != nil {
			return nil, err
		}
	}
	configDir := filepath.Join(root, "config", "nuclei")
	if runtime.GOOS == "darwin" {
		configDir = filepath.Join(root, "home", "Library", "Application Support", "nuclei")
	}
	if err := os.MkdirAll(configDir, 0755); err != nil {
		return nil, err
	}
	// Nuclei expects a YAML object here even without the default template bundle.
	file, err := os.OpenFile(filepath.Join(configDir, ".nuclei-ignore"), os.O_RDWR|os.O_CREATE, 0644)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && info.Size() == 0 {
		_, err = file.WriteString("{}\n")
	}
	closeErr := file.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return []string{
		"APPDATA=" + filepath.Join(root, "config"),
		"LOCALAPPDATA=" + filepath.Join(root, "cache"),
		"XDG_CONFIG_HOME=" + filepath.Join(root, "config"),
		"XDG_CACHE_HOME=" + filepath.Join(root, "cache"),
		"HOME=" + filepath.Join(root, "home"),
		"USERPROFILE=" + filepath.Join(root, "home"),
	}, nil
}
