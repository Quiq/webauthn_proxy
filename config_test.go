package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
)

func TestLoadConfiguration(t *testing.T) {
	configPath := t.TempDir()

	files := map[string]string{
		"config.yml": `
rpDisplayName: MyCompany
rpID: example.com
rpOrigins:
  - https://example.com
`,
		"cookie-secrets.yml": `
cookie_session_secrets:
  - first-secret
  - second-secret
`,
		"user-credentials.yaml": `
testMode: true
user_credentials:
  John@example.com: credential-john
  john@example.com: credential-john-lowercase
`,
	}

	for name, content := range files {
		if err := os.WriteFile(filepath.Join(configPath, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	viper.Reset()

	logger := logrus.New()
	logger.SetOutput(os.Stdout)

	userCredentials, err := loadConfiguration(configPath, logrus.NewEntry(logger))
	if err != nil {
		t.Fatalf("loadConfiguration returned an error: %v", err)
	}

	if !reflect.DeepEqual(
		userCredentials,
		map[string]string{
			"John@example.com": "credential-john",
			"john@example.com": "credential-john-lowercase",
		},
	) {
		t.Errorf("unexpected credentials: %#v", userCredentials)
	}

	var configuration Configuration
	if err := viper.Unmarshal(&configuration); err != nil {
		t.Fatal(err)
	}

	if configuration.RPID != "example.com" {
		t.Errorf("expected rpid to be example.com, got %s", configuration.RPID)
	}

	if !reflect.DeepEqual(
		configuration.CookieSessionSecrets,
		[]string{"first-secret", "second-secret"},
	) {
		t.Errorf("unexpected cookie session secrets: %v", configuration.CookieSessionSecrets)
	}

	if !configuration.TestMode {
		t.Error("expected testMode to be true")
	}
}

func TestLoadConfigurationIgnoresNonYAMLFiles(t *testing.T) {
	configPath := t.TempDir()

	if err := os.WriteFile(
		filepath.Join(configPath, "config.yml"),
		[]byte("testMode: true\n"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		filepath.Join(configPath, "notes.txt"),
		[]byte("not YAML"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	viper.Reset()

	logger := logrus.NewEntry(logrus.New())
	_, err := loadConfiguration(configPath, logger)
	if err != nil {
		t.Fatal(err)
	}

	if !viper.GetBool("testmode") {
		t.Error("expected testMode to be true")
	}
}

func TestLoadConfigurationWithoutUserCredentials(t *testing.T) {
	configPath := t.TempDir()

	if err := os.WriteFile(
		filepath.Join(configPath, "config.yml"),
		[]byte("testMode: true\n"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	viper.Reset()

	logger := logrus.NewEntry(logrus.New())
	userCredentials, err := loadConfiguration(configPath, logger)
	if err != nil {
		t.Fatal(err)
	}

	if len(userCredentials) != 0 {
		t.Errorf("expected empty user credentials, got %#v", userCredentials)
	}
}

func TestLoadConfigurationRejectsInvalidUserCredentials(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{
			name:    "not a map",
			content: "user_credentials: invalid\n",
		},
		{
			name: "non-string credential",
			content: `
user_credentials:
  John@example.com: 123
`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := t.TempDir()

			if err := os.WriteFile(
				filepath.Join(configPath, "config.yml"),
				[]byte(tt.content),
				0600,
			); err != nil {
				t.Fatal(err)
			}

			viper.Reset()

			logger := logrus.NewEntry(logrus.New())
			_, err := loadConfiguration(configPath, logger)
			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestLoadConfigurationRejectsDuplicateKeys(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
	}{
		{
			name: "same key in two files",
			files: map[string]string{
				"credentials.yml":      "user_credentials:\n  jane@example.com: credential-jane\n",
				"user-credentials.yml": "user_credentials:\n  John@example.com: credential-john\n",
			},
		},
		{
			name: "same key with different case in two files",
			files: map[string]string{
				"a.yml": "cookieSecure: true\n",
				"b.yml": "cookiesecure: false\n",
			},
		},
		{
			name: "same key with different case in one file",
			files: map[string]string{
				"config.yml": "cookieSecure: true\ncookiesecure: false\n",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := t.TempDir()

			for name, content := range tt.files {
				if err := os.WriteFile(filepath.Join(configPath, name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}

			viper.Reset()

			logger := logrus.NewEntry(logrus.New())
			if _, err := loadConfiguration(configPath, logger); err == nil {
				t.Fatal("expected an error for duplicate configuration key")
			}
		})
	}
}
