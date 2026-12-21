package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	yaml "go.yaml.in/yaml/v3"
)

// loadConfiguration loads all the YAML files in configPath and merges their
// configuration into Viper, except for "user_credentials" which is returned
// separately because usernames are case-sensitive (e.g. "John@example.com"),
// but Viper normalizes map keys to lowercase.
//
// Files are processed alphabetically. Each root-level key (compared
// case-insensitively) may be defined in only one file; a duplicate key is an
// error, so that no file can silently replace a value from another one.
func loadConfiguration(configPath string, logger *logrus.Entry) (map[string]string, error) {
	entries, err := os.ReadDir(configPath)
	if err != nil {
		return nil, fmt.Errorf("reading configuration directory %s: %w", configPath, err)
	}

	var filenames []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext == ".yml" || ext == ".yaml" {
			filenames = append(filenames, filepath.Join(configPath, entry.Name()))
		}
	}

	sort.Strings(filenames)

	if len(filenames) == 0 {
		return nil, fmt.Errorf("no .yml or .yaml configuration files found in %s", configPath)
	}

	config := make(map[string]any)
	keySources := make(map[string]string) // normalized key -> file that defined it

	for _, filename := range filenames {
		logger.Infof("Loading configuration file %s", filename)

		data, err := os.ReadFile(filename)
		if err != nil {
			return nil, fmt.Errorf("reading configuration file %s: %w", filename, err)
		}

		var configCurrent map[string]any
		if err := yaml.Unmarshal(data, &configCurrent); err != nil {
			return nil, fmt.Errorf("parsing configuration file %s: %w", filename, err)
		}

		if configCurrent == nil { // This can happen if e.g. the file is empty
			continue
		}

		for key, value := range configCurrent {
			// Viper treats setting names as case-insensitive
			normalizedKey := strings.ToLower(key)

			if source, exists := keySources[normalizedKey]; exists {
				if source == filename {
					return nil, fmt.Errorf(
						"configuration setting %q is defined more than once in %s",
						key, filename,
					)
				}
				return nil, fmt.Errorf(
					"configuration setting %q is defined in both %s and %s; define it in only one file",
					key, source, filename,
				)
			}

			config[normalizedKey] = value
			keySources[normalizedKey] = filename
		}
	}

	var userCredentials map[string]string
	if userCredsRaw, exists := config["user_credentials"]; exists && userCredsRaw != nil {
		userCredsMapRaw, ok := userCredsRaw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid user_credentials type: %T", userCredsRaw)
		}

		userCredentials = make(map[string]string, len(userCredsMapRaw))
		for username, credRaw := range userCredsMapRaw {
			cred, ok := credRaw.(string)
			if !ok {
				return nil, fmt.Errorf("invalid credential type for user %q: %T", username, credRaw)
			}

			userCredentials[username] = cred
		}

		delete(config, "user_credentials")
	}

	if err := viper.MergeConfigMap(config); err != nil {
		return nil, fmt.Errorf("merging configuration into Viper: %w", err)
	}

	return userCredentials, nil
}
