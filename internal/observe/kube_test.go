package observe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// The lister pages through the namespace's Applications with the pod's token, and reads each
// one's owning ApplicationSets, statuses and images.
func TestKubeLister_PagesAndReadsOwners(t *testing.T) {
	calls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer pod-token" {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		if r.URL.Path != "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications" {
			t.Errorf("path = %s", r.URL.Path)
		}
		if r.URL.Query().Get("continue") == "" {
			_, _ = w.Write([]byte(`{"metadata":{"continue":"next"},"items":[{"metadata":{"name":"a","ownerReferences":[{"kind":"ApplicationSet","name":"production"}]},"status":{"sync":{"status":"Synced"},"health":{"status":"Healthy"},"summary":{"images":["x:1"]}}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"name":"b"},"status":{"operationState":{"phase":"Running"}}}]}`))
	}))
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("pod-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := &KubeLister{baseURL: srv.URL, namespace: "argocd", tokenPath: token, client: srv.Client()}
	apps, err := k.ListApplications(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(apps) != 2 {
		t.Fatalf("calls %d, apps %+v", calls, apps)
	}
	if apps[0].Name != "a" || len(apps[0].OwnerSets) != 1 || apps[0].OwnerSets[0] != "production" || apps[0].SyncStatus != "Synced" || apps[0].Images[0] != "x:1" {
		t.Fatalf("a = %+v", apps[0])
	}
	if apps[1].OperationPhase != "Running" || len(apps[1].OwnerSets) != 0 {
		t.Fatalf("b = %+v", apps[1])
	}
}

func TestKubeLister_ExplainsAForbiddenList(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(token, []byte("t"), 0o600)
	k := &KubeLister{baseURL: srv.URL, namespace: "argocd", tokenPath: token, client: srv.Client()}
	if _, err := k.ListApplications(context.Background()); err == nil {
		t.Fatal("a 403 was not an error")
	}
}

func TestInClusterLister_OutsideAClusterIsAnError(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := InClusterLister("argocd"); err == nil {
		t.Fatal("expected an error outside a cluster")
	}
}
