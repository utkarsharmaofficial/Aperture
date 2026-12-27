// Command operator runs the Aperture Kubernetes operator.
package main

import (
	"flag"
	"log/slog"
	"os"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/utkarsharmaofficial/aperture/api/v1alpha1"
	"github.com/utkarsharmaofficial/aperture/internal/operator"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctrl.SetLogger(logr.FromSlogHandler(log.Handler()))
	if err := run(); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	namespace := flag.String("namespace", os.Getenv("POD_NAMESPACE"), "namespace to watch")
	configMap := flag.String("configmap", "aperture-registry", "ConfigMap to write")
	insecure := flag.Bool("allow-insecure-upstreams", false, "accept http:// servers")
	flag.Parse()

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return err
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme,
		// Watching one namespace lets a Role suffice instead of a ClusterRole.
		Cache:                   cache.Options{DefaultNamespaces: map[string]cache.Config{*namespace: {}}},
		LeaderElection:          true,
		LeaderElectionID:        "aperture-operator",
		LeaderElectionNamespace: *namespace,
		HealthProbeBindAddress:  ":8081",
		Metrics:                 metricsserver.Options{BindAddress: ":8080"},
	})
	if err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		return err
	}
	r := &operator.Reconciler{Client: mgr.GetClient(), Namespace: *namespace, ConfigMap: *configMap, AllowInsecure: *insecure}
	if err := r.Setup(mgr); err != nil {
		return err
	}
	return mgr.Start(ctrl.SetupSignalHandler())
}
