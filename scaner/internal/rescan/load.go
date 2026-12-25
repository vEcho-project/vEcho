package rescan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func LoadBundle(path string) (Bundle, error) {
	if strings.TrimSpace(path) == "" {
		return Bundle{}, errors.New("rescan bundle path is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Bundle{}, err
	}
	var bundle Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return Bundle{}, err
	}
	return bundle, ValidateBundle(bundle)
}

func LoadGuidance(path string) ([]GuidanceRecord, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	records, err := parseGuidanceJSON(data)
	if err == nil {
		return records, validateGuidance(records)
	}
	content := strings.TrimSpace(string(data))
	if content == "" {
		return nil, fmt.Errorf("rescan guidance file is empty: %s", path)
	}
	return []GuidanceRecord{{Source: sourceFromPath(path), Content: content}}, nil
}

func ValidateBundle(bundle Bundle) error {
	if strings.TrimSpace(bundle.ProjectID) == "" {
		return errors.New("rescan bundle project_id is required")
	}
	if strings.TrimSpace(bundle.RepoPath) == "" {
		return errors.New("rescan bundle repo_path is required")
	}
	if bundle.KnownVulnerabilities == nil {
		return errors.New("rescan bundle known_vulnerabilities must be present")
	}
	if bundle.Guidance == nil {
		return errors.New("rescan bundle guidance must be present")
	}
	return validateGuidance(bundle.Guidance)
}

func MergeGuidance(bundle Bundle, extra []GuidanceRecord) []GuidanceRecord {
	out := make([]GuidanceRecord, 0, len(bundle.Guidance)+len(extra))
	out = append(out, bundle.Guidance...)
	out = append(out, extra...)
	for i := range out {
		if strings.TrimSpace(out[i].Source) == "" {
			out[i].Source = "rescan_guidance"
		}
		if strings.TrimSpace(out[i].ProjectID) == "" {
			out[i].ProjectID = bundle.ProjectID
		}
	}
	return out
}

func parseGuidanceJSON(data []byte) ([]GuidanceRecord, error) {
	var list []GuidanceRecord
	if err := json.Unmarshal(data, &list); err == nil {
		return list, nil
	}
	var one GuidanceRecord
	if err := json.Unmarshal(data, &one); err == nil && strings.TrimSpace(one.Content) != "" {
		return []GuidanceRecord{one}, nil
	}
	var wrapped struct {
		Guidance []GuidanceRecord `json:"guidance"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return nil, err
	}
	return wrapped.Guidance, nil
}

func validateGuidance(records []GuidanceRecord) error {
	for i, item := range records {
		if strings.TrimSpace(item.Content) == "" {
			return fmt.Errorf("guidance[%d].content is required", i)
		}
	}
	return nil
}

func sourceFromPath(path string) string {
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	if ext != "" {
		base = strings.TrimSuffix(base, ext)
	}
	base = strings.TrimSpace(base)
	if base == "" {
		return "rescan_guidance"
	}
	return base
}
