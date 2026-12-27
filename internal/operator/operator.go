// Package operator turns MCPServer resources into the gateway's registry file.
//
// All servers of a namespace end up in one ConfigMap, which the gateway mounts.
// The gateway itself needs no access to the Kubernetes API.
package operator

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/utkarsharmaofficial/aperture/api/v1alpha1"
	"github.com/utkarsharmaofficial/aperture/internal/pins"
	"github.com/utkarsharmaofficial/aperture/internal/registry"
)

// RegistryKey is the ConfigMap key that holds the registry file.
const RegistryKey = "registry.json"

// Reconciler rebuilds the registry ConfigMap from all MCPServers.
type Reconciler struct {
	Client        client.Client
	Namespace     string
	ConfigMap     string
	AllowInsecure bool // permit http:// servers
}

// Setup registers the reconciler. Every event maps to the same request, because
// the ConfigMap is always built as a whole.
func (r *Reconciler) Setup(mgr ctrl.Manager) error {
	target := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: r.Namespace, Name: r.ConfigMap}}
	enqueue := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{target}
	})
	ours := predicate.NewPredicateFuncs(func(o client.Object) bool { return o.GetName() == r.ConfigMap })
	return ctrl.NewControllerManagedBy(mgr).
		Named("mcpserver-registry").
		// Status updates do not change the generation, so our own do not loop.
		Watches(&v1alpha1.MCPServer{}, enqueue, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// Repairs manual edits of the ConfigMap.
		Watches(&corev1.ConfigMap{}, enqueue, builder.WithPredicates(ours)).
		Complete(r)
}

// Reconcile implements reconcile.Reconciler.
func (r *Reconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	var list v1alpha1.MCPServerList
	if err := r.Client.List(ctx, &list, client.InNamespace(r.Namespace)); err != nil {
		return reconcile.Result{}, err
	}
	slices.SortFunc(list.Items, func(a, b v1alpha1.MCPServer) int { return cmp.Compare(a.Name, b.Name) })

	file := registry.File{Servers: []registry.Server{}}
	invalid := map[string]error{}
	for _, item := range list.Items {
		if !item.DeletionTimestamp.IsZero() {
			continue
		}
		s := registry.Server{
			Name: item.Name, URL: item.Spec.URL, Pinning: pins.Mode(item.Spec.Pinning),
			RequiresCredential: item.Spec.RequiresCredential, RedactArguments: item.Spec.RedactArguments,
			TimeoutSeconds: item.Spec.TimeoutSeconds,
		}
		// The gateway rejects a file with any invalid entry, so one bad resource
		// must not get in and block changes to all the others.
		if err := s.Validate(r.AllowInsecure); err != nil {
			invalid[item.Name] = err
			continue
		}
		file.Servers = append(file.Servers, s)
	}
	raw, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return reconcile.Result{}, err
	}

	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: r.ConfigMap}}
	result, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		if cm.Labels == nil {
			cm.Labels = map[string]string{}
		}
		cm.Labels["app.kubernetes.io/managed-by"] = "aperture-operator"
		cm.Data = map[string]string{RegistryKey: string(raw)}
		return nil
	})
	if err != nil {
		return reconcile.Result{}, err
	}
	if result != controllerutil.OperationResultNone {
		log.FromContext(ctx).Info("registry written", "servers", len(file.Servers), "invalid", len(invalid))
	}

	var errs []error
	for i := range list.Items {
		item := &list.Items[i]
		if !item.DeletionTimestamp.IsZero() {
			continue
		}
		cond := metav1.Condition{
			Type: v1alpha1.ConditionRegistered, Status: metav1.ConditionTrue, Reason: "Registered",
			Message: "The server is in the gateway's registry.", ObservedGeneration: item.Generation,
		}
		if err := invalid[item.Name]; err != nil {
			cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "Invalid", err.Error()
		}
		if meta.SetStatusCondition(&item.Status.Conditions, cond) {
			errs = append(errs, client.IgnoreNotFound(r.Client.Status().Update(ctx, item)))
		}
	}
	return reconcile.Result{}, errors.Join(errs...)
}
