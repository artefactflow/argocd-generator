package render

import (
	"fmt"
	"strings"
	"testing"

	"github.com/artefactflow/argocd-generator/internal/sbom"
)

// A platform SBOM (its subject has the CycloneDX type `platform`) describes what the environment runs on. Argo CD deploys none of it: not with argocd_* properties, not with DeployUnconfigured. The application beside it still renders.
func TestVersions_PlatformSBOMRendersNothing(t *testing.T) {
	platform := &sbom.Version{
		Version:  "1.30.4",
		Metadata: &sbom.Metadata{Component: &sbom.MetadataComponent{Type: "platform", Name: "prod-cluster"}},
		Components: []sbom.Component{
			{Name: "k3s", Type: "application", PURL: "pkg:generic/k3s@1.30.4", Version: "1.30.4", Properties: []sbom.Property{{Name: "argocd_namespace", Value: "kube-system"}}},
			{Name: "ubuntu", Type: "operating-system", PURL: "pkg:generic/ubuntu@24.04", Version: "24.04"},
		},
	}
	app := &sbom.Version{
		Version:  "2.1.0",
		Metadata: &sbom.Metadata{Component: &sbom.MetadataComponent{Type: "application", Name: "payments"}},
		Components: []sbom.Component{
			{Name: "payments", Type: "container", PURL: "pkg:oci/payments@sha256%3Aabc?repository_url=ghcr.io/acme/payments", Version: "2.1.0", Properties: []sbom.Property{{Name: "argocd_namespace", Value: "payments"}}},
		},
	}

	for _, deployUnconfigured := range []bool{false, true} {
		cfg := Defaults()
		cfg.DeployUnconfigured = deployUnconfigured
		params, notices, err := Versions(cfg, platform, app)
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		for _, p := range params {
			rendered := fmt.Sprint(p)
			if strings.Contains(rendered, "k3s") || strings.Contains(rendered, "ubuntu") {
				t.Errorf("deploy-unconfigured=%v: a platform component was rendered: %v", deployUnconfigured, p)
			}
		}
		if len(params) != 1 {
			t.Errorf("deploy-unconfigured=%v: want the application only, got %d params", deployUnconfigured, len(params))
		}
		found := false
		for _, n := range notices {
			if n.Reason == ReasonPlatformSBOM {
				found = true
				if n.Name != "prod-cluster" || !n.Excluded {
					t.Errorf("notice = %+v", n)
				}
			}
		}
		if !found {
			t.Error("leaving a whole SBOM out must be said, never silent")
		}
	}
}
