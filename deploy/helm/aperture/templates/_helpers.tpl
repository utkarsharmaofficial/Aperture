{{- define "aperture.labels" -}}
app.kubernetes.io/name: aperture
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "aperture.podSecurity" -}}
runAsNonRoot: true
seccompProfile: { type: RuntimeDefault }
{{- end }}

{{- define "aperture.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: { drop: [ALL] }
{{- end }}
