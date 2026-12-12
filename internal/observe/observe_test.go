package observe

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"testing"
	"time"

	"github.com/artefactflow/argocd-generator/internal/afclient"
)

type fakeLister struct {
	apps []Application
	err  error
}

func (f fakeLister) ListApplications(context.Context) ([]Application, error) { return f.apps, f.err }

type sent struct {
	env string
	obs afclient.Observation
}

type fakeReporter struct {
	resolved int
	sent     []sent
	failEnv  string
}

func (f *fakeReporter) ResolveEnvironmentID(_ context.Context, ref string) (string, error) {
	f.resolved++
	if ref == f.failEnv {
		return "", errors.New("no such environment")
	}
	return "id-" + ref, nil
}

func (f *fakeReporter) ReportObservation(_ context.Context, env string, o afclient.Observation) error {
	f.sent = append(f.sent, sent{env, o})
	return nil
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestParseApplicationSets(t *testing.T) {
	got, err := ParseApplicationSets(" production=prod , staging=staging ")
	if err != nil || !reflect.DeepEqual(got, map[string]string{"production": "prod", "staging": "staging"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := ParseApplicationSets("production"); err == nil {
		t.Fatal("a pair without an environment was accepted")
	}
}

// Only Applications of an observed ApplicationSet are reported, each to its environment, with
// Argo CD's statuses in the API's words; the environment is resolved once.
func TestPass_ReportsTheObservedApplications(t *testing.T) {
	lister := fakeLister{apps: []Application{
		{Name: "checkout", OwnerSets: []string{"production"}, SyncStatus: "Synced", HealthStatus: "Healthy", Images: []string{"b:2", "a:1"}},
		{Name: "cart", OwnerSets: []string{"production"}, SyncStatus: "OutOfSync", HealthStatus: "Degraded", Images: []string{"c:1"}},
		{Name: "rolling", OwnerSets: []string{"production"}, SyncStatus: "Synced", HealthStatus: "Healthy", OperationPhase: "Running", Images: []string{"d:1"}},
		{Name: "other", OwnerSets: []string{"someone-else"}, Images: []string{"e:1"}},
		{Name: "config-only", OwnerSets: []string{"production"}},
	}}
	rep := &fakeReporter{}
	o, err := New(lister, rep, Config{ApplicationSets: map[string]string{"production": "prod"}, Interval: time.Minute, Version: "1.2.3", Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	o.Pass(context.Background())
	if len(rep.sent) != 3 || rep.resolved != 1 {
		t.Fatalf("sent %d, resolved %d", len(rep.sent), rep.resolved)
	}
	first := rep.sent[0]
	if first.env != "id-prod" || first.obs.Application != "checkout" || first.obs.SyncStatus != "synced" || first.obs.HealthStatus != "healthy" ||
		!reflect.DeepEqual(first.obs.Images, []string{"a:1", "b:2"}) || first.obs.Producer != (afclient.ObservationProducer{Name: "argocd-generator", Version: "1.2.3"}) {
		t.Fatalf("first = %+v", first)
	}
	if rep.sent[1].obs.SyncStatus != "out_of_sync" || rep.sent[1].obs.HealthStatus != "degraded" {
		t.Fatalf("second = %+v", rep.sent[1])
	}
	if rep.sent[2].obs.SyncStatus != "unknown" {
		t.Fatalf("an operation in progress must not read as synced: %+v", rep.sent[2])
	}
}

func TestPass_OneEnvironmentFailingDoesNotStopTheOthers(t *testing.T) {
	lister := fakeLister{apps: []Application{
		{Name: "a", OwnerSets: []string{"broken"}, Images: []string{"a:1"}},
		{Name: "b", OwnerSets: []string{"production"}, Images: []string{"b:1"}},
	}}
	rep := &fakeReporter{failEnv: "gone"}
	o, _ := New(lister, rep, Config{ApplicationSets: map[string]string{"broken": "gone", "production": "prod"}, Interval: time.Minute, Logger: quiet()})
	o.Pass(context.Background())
	if len(rep.sent) != 1 || rep.sent[0].obs.Application != "b" {
		t.Fatalf("sent = %+v", rep.sent)
	}
}

// A failed report forgets the environment's id, so a recreated environment is found again.
func TestPass_AFailedReportResolvesTheEnvironmentAgain(t *testing.T) {
	rep := &failingReporter{}
	o, _ := New(fakeLister{apps: []Application{{Name: "a", OwnerSets: []string{"p"}, Images: []string{"a:1"}}}}, rep, Config{ApplicationSets: map[string]string{"p": "prod"}, Interval: time.Minute, Logger: quiet()})
	o.Pass(context.Background())
	o.Pass(context.Background())
	if rep.resolved != 2 {
		t.Fatalf("resolved %d times, want 2", rep.resolved)
	}
}

type failingReporter struct{ fakeReporter }

func (f *failingReporter) ReportObservation(context.Context, string, afclient.Observation) error {
	return errors.New("404")
}

func TestPass_CapsTheImages(t *testing.T) {
	images := make([]string, 60)
	for i := range images {
		images[i] = "img:" + string(rune('A'+i%26)) + string(rune('a'+i/26))
	}
	rep := &fakeReporter{}
	o, _ := New(fakeLister{apps: []Application{{Name: "big", OwnerSets: []string{"p"}, Images: images}}}, rep, Config{ApplicationSets: map[string]string{"p": "prod"}, Interval: time.Minute, Logger: quiet()})
	o.Pass(context.Background())
	if len(rep.sent[0].obs.Images) != maxImages {
		t.Fatalf("images = %d", len(rep.sent[0].obs.Images))
	}
}

func TestNew_RefusesAnEmptyConfiguration(t *testing.T) {
	if _, err := New(fakeLister{}, &fakeReporter{}, Config{Interval: time.Minute}); err == nil {
		t.Fatal("no ApplicationSet accepted")
	}
	if _, err := New(fakeLister{}, &fakeReporter{}, Config{ApplicationSets: map[string]string{"a": "b"}}); err == nil {
		t.Fatal("a zero interval accepted")
	}
}
