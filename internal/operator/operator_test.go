//go:build integration

package operator

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/k3s"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/clientcmd"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/utkarsharmaofficial/aperture/api/v1alpha1"
	"github.com/utkarsharmaofficial/aperture/internal/registry"
)

func TestOperatorAgainstKubernetes(t *testing.T) {
	ctrl.SetLogger(logr.FromSlogHandler(slog.NewTextHandler(io.Discard, nil)))
	ctx := t.Context()
	cluster, err := k3s.Run(ctx, "rancher/k3s:v1.37.4-k3s1")
	testcontainers.CleanupContainer(t, cluster)
	if err != nil {
		t.Fatal(err)
	}
	kubeconfig, err := cluster.GetKubeConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.RESTConfigFromKubeConfig(kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{Paths: []string{"../../deploy/helm/aperture/crds"}, ErrorIfPathMissing: true}); err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = v1alpha1.AddToScheme(scheme)
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Reconciler{Client: mgr.GetClient(), Namespace: "default", ConfigMap: "reg"}).Setup(mgr); err != nil {
		t.Fatal(err)
	}
	mgrCtx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = mgr.Start(mgrCtx) }()
	t.Cleanup(func() { stop(); <-stopped })

	k, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	server := func(name, url string) *v1alpha1.MCPServer {
		return &v1alpha1.MCPServer{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name}, Spec: v1alpha1.MCPServerSpec{URL: url}}
	}
	// names reads the registry the way the gateway does.
	names := func() string {
		var cm corev1.ConfigMap
		if err := k.Get(ctx, client.ObjectKey{Namespace: "default", Name: "reg"}, &cm); err != nil {
			return "missing"
		}
		servers, err := registry.Parse([]byte(cm.Data[RegistryKey]), false)
		if err != nil {
			return "invalid: " + err.Error()
		}
		out := ""
		for _, s := range servers {
			out += s.Name + " "
		}
		return out
	}
	waitFor := func(want string) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); names() != want; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("registry has %q, want %q", names(), want)
			}
		}
	}

	crm := server("crm", "https://crm.example/mcp")
	for _, s := range []*v1alpha1.MCPServer{crm, server("docs", "https://docs.example/mcp"), server("plain", "http://plain.example/mcp")} {
		if err := k.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	waitFor("crm docs ") // the plain HTTP server is left out and does not block the rest

	for name, want := range map[string]metav1.ConditionStatus{"crm": metav1.ConditionTrue, "plain": metav1.ConditionFalse} {
		var got v1alpha1.MCPServer
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			_ = k.Get(ctx, client.ObjectKey{Namespace: "default", Name: name}, &got)
			c := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionRegistered)
			if c != nil && c.Status == want && c.ObservedGeneration == got.Generation {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("%s: status %+v, want %s", name, got.Status, want)
			}
		}
		if got.Spec.Pinning != "manual" || got.Spec.TimeoutSeconds != 60 {
			t.Errorf("%s: defaults not applied: %+v", name, got.Spec)
		}
	}

	if err := k.Delete(ctx, crm); err != nil {
		t.Fatal(err)
	}
	waitFor("docs ")

	// Somebody edits the ConfigMap by hand.
	raw, _ := json.Marshal(registry.File{})
	cm := corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "reg"}, Data: map[string]string{RegistryKey: string(raw)}}
	if err := k.Update(ctx, &cm); err != nil {
		t.Fatal(err)
	}
	waitFor("docs ")

	// The API server itself rejects malformed resources.
	badPinning := server("bad", "https://x.example")
	badPinning.Spec.Pinning = "off"
	for name, s := range map[string]*v1alpha1.MCPServer{
		"file url":           server("bad", "file:///etc/passwd"),
		"credentials in url": server("bad", "https://user:pass@x.example"),
		"name with a dot":    server("a.b", "https://x.example"),
		"unknown pinning":    badPinning,
	} {
		if err := k.Create(ctx, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
