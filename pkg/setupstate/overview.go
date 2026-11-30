package setupstate

import (
	"context"
	"strings"
)

func BuildOverview(ctx context.Context, cfg AppSetupConfig, providers map[Capability]StatusProvider) (SetupOverview, error) {
	providerSnapshot := make(map[Capability]StatusProvider, len(providers))
	for capability, provider := range providers {
		providerSnapshot[capability] = provider
	}
	providers = providerSnapshot
	cfg.AppID = strings.TrimSpace(cfg.AppID)
	cfg.DisplayName = strings.TrimSpace(cfg.DisplayName)
	if cfg.AppID == "" || cfg.DisplayName == "" {
		return SetupOverview{}, ErrInvalidConfig
	}
	enabled, err := normalizeCapabilities(cfg.EnabledCapabilities)
	if err != nil {
		return SetupOverview{}, err
	}
	overview := SetupOverview{AppID: cfg.AppID, DisplayName: cfg.DisplayName, Ready: true}
	for _, capability := range enabled {
		provider := providers[capability]
		if provider == nil {
			status := CapabilityStatus{Capability: capability, Enabled: true, Ready: false, State: StateBlocked, Summary: "setup status provider is not configured"}
			overview.Capabilities = append(overview.Capabilities, status)
			overview.BlockingIssues = append(overview.BlockingIssues, SetupIssue{Capability: capability, Code: "provider_missing", Message: "setup status provider is not configured", Blocking: true})
			overview.Ready = false
			continue
		}
		status, err := provider.SetupStatus(ctx)
		if err != nil {
			status = CapabilityStatus{Capability: capability, Enabled: true, Ready: false, State: StateBlocked, Summary: "setup status is unavailable"}
			overview.BlockingIssues = append(overview.BlockingIssues, SetupIssue{Capability: capability, Code: "provider_error", Message: "setup status is unavailable", Blocking: true})
			overview.Ready = false
		} else {
			status.Summary = safeSummary(status.Summary, "setup status is available")
			status.Capability = capability
			status.Enabled = true
			switch status.State {
			case "", StateReady:
				if status.Ready {
					status.State = StateReady
				} else {
					status.State = StateBlocked
				}
			case StateWarning:
				overview.Warnings = append(overview.Warnings, SetupIssue{Capability: capability, Code: "capability_warning", Message: status.Summary, Blocking: false})
			case StateBlocked, StateDisabled, StateUnknown:
				status.Ready = false
			default:
				status.State = StateUnknown
				status.Ready = false
			}
			if !status.Ready {
				overview.BlockingIssues = append(overview.BlockingIssues, SetupIssue{Capability: capability, Code: "capability_not_ready", Message: status.Summary, Blocking: true})
				overview.Ready = false
			}
		}
		overview.Capabilities = append(overview.Capabilities, status)
	}
	return overview, nil
}

func normalizeCapabilities(in []Capability) ([]Capability, error) {
	seen := map[Capability]bool{}
	var out []Capability
	for _, cap := range in {
		switch cap {
		case CapabilityAuth, CapabilityUpdates, CapabilityDeviceLink, CapabilityProfileMesh, CapabilityProfileSync, CapabilityRelay, CapabilitySecurityPosture:
			if !seen[cap] {
				out = append(out, cap)
				seen[cap] = true
			}
		default:
			return nil, ErrInvalidConfig
		}
	}
	return out, nil
}

func safeSummary(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	if strings.Contains(value, `:\`) || strings.Contains(value, "/") || strings.Contains(strings.ToLower(value), "secret") || strings.Contains(strings.ToLower(value), "token") {
		return fallback
	}
	return value
}
