// Package v1alpha1 defines the MCPServer resource.
//
// +kubebuilder:object:generate=true
// +groupName=aperture.utkarsharmaofficial.in
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GroupVersion is the API group and version of this package.
var GroupVersion = schema.GroupVersion{Group: "aperture.utkarsharmaofficial.in", Version: "v1alpha1"}

// AddToScheme registers the types of this package.
func AddToScheme(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &MCPServer{}, &MCPServerList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}

// ConditionRegistered is true once the gateway's registry contains the server.
const ConditionRegistered = "Registered"

// MCPServerSpec describes an upstream MCP server.
type MCPServerSpec struct {
	// URL of the server's Streamable HTTP endpoint.
	// +kubebuilder:validation:Pattern=`^https?://[^@\s]+$`
	// +kubebuilder:validation:MaxLength=2048
	URL string `json:"url"`

	// Pinning decides about tools seen for the first time. "manual" holds them
	// until an administrator approves them.
	// +kubebuilder:validation:Enum=trust-on-first-use;manual
	// +kubebuilder:default=manual
	// +optional
	Pinning string `json:"pinning,omitempty"`

	// RequiresCredential makes calls fail until a credential has been stored
	// through the admin API. Credentials never belong in this resource.
	// +optional
	RequiresCredential bool `json:"requiresCredential,omitempty"`

	// RedactArguments removes personal data, not only secrets, from arguments.
	// +optional
	RedactArguments bool `json:"redactArguments,omitempty"`

	// TimeoutSeconds limits one tool call.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=300
	// +kubebuilder:default=60
	// +optional
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
}

// MCPServerStatus is the observed state.
type MCPServerStatus struct {
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// MCPServer registers an upstream MCP server with the gateway. Its tools appear
// as "<name>__<tool>".
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="URL",type=string,JSONPath=`.spec.url`
// +kubebuilder:printcolumn:name="Pinning",type=string,JSONPath=`.spec.pinning`
// +kubebuilder:printcolumn:name="Registered",type=string,JSONPath=`.status.conditions[?(@.type=="Registered")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 40 && !self.metadata.name.contains('.')",message="name must be at most 40 characters without dots"
type MCPServer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   MCPServerSpec   `json:"spec"`
	Status MCPServerStatus `json:"status,omitempty"`
}

// MCPServerList is a list of MCPServers.
//
// +kubebuilder:object:root=true
type MCPServerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MCPServer `json:"items"`
}
