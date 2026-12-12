package observe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// In-cluster service-account files, mounted by Kubernetes when the pod's token is automounted.
const (
	serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	tokenFile         = serviceAccountDir + "/token"
	caFile            = serviceAccountDir + "/ca.crt"
	namespaceFile     = serviceAccountDir + "/namespace"
)

// listPageSize bounds one page of the Application list.
const listPageSize = 500

// maxBodyBytes bounds one page read from the Kubernetes API.
const maxBodyBytes = 32 << 20

// Application is the part of an Argo CD Application the observer reads.
type Application struct {
	Name           string
	OwnerSets      []string // names of the ApplicationSets that own it
	SyncStatus     string
	HealthStatus   string
	Images         []string
	OperationPhase string
}

// KubeLister lists the Argo CD Applications of one namespace through the Kubernetes API, with the pod's own service-account token. It needs get and list on applications.argoproj.io there, and nothing else.
type KubeLister struct {
	baseURL   string
	namespace string
	tokenPath string
	client    *http.Client
}

// InClusterLister builds a KubeLister from the pod's environment. namespace may be empty to use the pod's own namespace.
func InClusterLister(namespace string) (*KubeLister, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("not running in a cluster: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are unset")
	}
	if namespace == "" {
		raw, err := os.ReadFile(namespaceFile)
		if err != nil {
			return nil, fmt.Errorf("read the pod's namespace: %w", err)
		}
		namespace = strings.TrimSpace(string(raw))
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read the cluster CA (is the service-account token mounted?): %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("the cluster CA holds no certificate")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &KubeLister{
		baseURL:   "https://" + net.JoinHostPort(host, port),
		namespace: namespace,
		tokenPath: tokenFile,
		client:    &http.Client{Transport: transport, Timeout: 30 * time.Second},
	}, nil
}

type applicationList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []struct {
		Metadata struct {
			Name            string `json:"name"`
			OwnerReferences []struct {
				Kind string `json:"kind"`
				Name string `json:"name"`
			} `json:"ownerReferences"`
		} `json:"metadata"`
		Status struct {
			Sync struct {
				Status string `json:"status"`
			} `json:"sync"`
			Health struct {
				Status string `json:"status"`
			} `json:"health"`
			Summary struct {
				Images []string `json:"images"`
			} `json:"summary"`
			OperationState struct {
				Phase string `json:"phase"`
			} `json:"operationState"`
		} `json:"status"`
	} `json:"items"`
}

// ListApplications returns every Application of the namespace. The token is read on every call, because Kubernetes rotates a projected token in place.
func (k *KubeLister) ListApplications(ctx context.Context) ([]Application, error) {
	token, err := os.ReadFile(k.tokenPath)
	if err != nil {
		return nil, fmt.Errorf("read the service-account token: %w", err)
	}
	var apps []Application
	cont := ""
	for page := 0; page < 1000; page++ {
		q := url.Values{}
		q.Set("limit", fmt.Sprint(listPageSize))
		if cont != "" {
			q.Set("continue", cont)
		}
		u := k.baseURL + "/apis/argoproj.io/v1alpha1/namespaces/" + url.PathEscape(k.namespace) + "/applications?" + q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		req.Header.Set("Accept", "application/json")
		resp, err := k.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("list applications: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read applications: %w", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("list applications: the Kubernetes API answered %d (does the service account have get and list on applications.argoproj.io in %s?)", resp.StatusCode, k.namespace)
		}
		var list applicationList
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, fmt.Errorf("decode applications: %w", err)
		}
		for _, item := range list.Items {
			app := Application{
				Name:           item.Metadata.Name,
				SyncStatus:     item.Status.Sync.Status,
				HealthStatus:   item.Status.Health.Status,
				Images:         item.Status.Summary.Images,
				OperationPhase: item.Status.OperationState.Phase,
			}
			for _, o := range item.Metadata.OwnerReferences {
				if o.Kind == "ApplicationSet" {
					app.OwnerSets = append(app.OwnerSets, o.Name)
				}
			}
			apps = append(apps, app)
		}
		if list.Metadata.Continue == "" {
			return apps, nil
		}
		cont = list.Metadata.Continue
	}
	return nil, fmt.Errorf("list applications: too many pages")
}
