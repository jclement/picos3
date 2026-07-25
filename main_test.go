package main

import "testing"

func TestConfigurationParsersRejectNegativeValues(t *testing.T) {
	for _, value := range []string{"-1", "-1GB", "NaNGB"} {
		if _, err := parseSize(value); err == nil {
			t.Errorf("parseSize(%q) succeeded", value)
		}
	}
	for _, value := range []string{"-1h", "-1d", "NaNd"} {
		if _, err := parseDuration(value); err == nil {
			t.Errorf("parseDuration(%q) succeeded", value)
		}
	}
}

func TestValidBucketName(t *testing.T) {
	for _, name := range []string{"picos3", "backup.example", "my-bucket-1"} {
		if !validBucketName(name) {
			t.Errorf("validBucketName(%q) = false", name)
		}
	}
	for _, name := range []string{"ab", "UPPER", "bad_name", "-leading", "trailing.", "127.0.0.1", "a..b"} {
		if validBucketName(name) {
			t.Errorf("validBucketName(%q) = true", name)
		}
	}
}
