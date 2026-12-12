package egresswire

import (
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func volumeNames(vs []corev1.Volume) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.Name)
	}
	return out
}

func volumeByName(vs []corev1.Volume, name string) (corev1.Volume, bool) {
	for _, v := range vs {
		if v.Name == name {
			return v, true
		}
	}
	return corev1.Volume{}, false
}

// TestSidecarVolumesGateOff pins the gate-off volume set: the shared wiring
// only (server-options, extproc emptyDir, envoy-bootstrap with the
// envoy.yaml -> bootstrap.yaml remap, the projected kube-api-token trio,
// proctor-ca, proctor-token) and never the gate volumes.
func TestSidecarVolumesGateOff(t *testing.T) {
	vs := SidecarVolumes(SidecarOptions{
		BootstrapConfigMapName:     "bootstrap",
		ServerOptionsConfigMapName: "server-options-cm",
	})
	want := []string{
		VolumeNameServerOptions,
		VolumeNameDecisionPointExtProc,
		VolumeNameEnvoyBootstrap,
		VolumeNameKubeAPIToken,
		VolumeNameProctorCA,
		VolumeNameProctorToken,
	}
	if !reflect.DeepEqual(volumeNames(vs), want) {
		t.Fatalf("gate-off volume set = %#v, want %#v", volumeNames(vs), want)
	}
	// The bootstrap remap.
	bootstrap, _ := volumeByName(vs, VolumeNameEnvoyBootstrap)
	cm := bootstrap.VolumeSource.ConfigMap
	if cm == nil || cm.Name != "bootstrap" ||
		!reflect.DeepEqual(cm.Items, []corev1.KeyToPath{{Key: "envoy.yaml", Path: "bootstrap.yaml"}}) {
		t.Fatalf("envoy-bootstrap volume = %#v", bootstrap)
	}
	// The extproc volume is a bare emptyDir.
	ext, _ := volumeByName(vs, VolumeNameDecisionPointExtProc)
	if ext.EmptyDir == nil || ext.EmptyDir.SizeLimit != nil {
		t.Fatalf("decision-point-extproc must be a bare emptyDir: %#v", ext)
	}
	// kube-api-token carries the full InClusterConfig trio.
	kube, _ := volumeByName(vs, VolumeNameKubeAPIToken)
	proj := kube.Projected
	if proj == nil || len(proj.Sources) != 3 ||
		proj.Sources[0].ServiceAccountToken == nil || proj.Sources[0].ServiceAccountToken.Path != "token" ||
		*proj.Sources[0].ServiceAccountToken.ExpirationSeconds != 3600 ||
		proj.Sources[1].ConfigMap == nil || proj.Sources[1].ConfigMap.Name != "kube-root-ca.crt" ||
		proj.Sources[2].DownwardAPI == nil ||
		proj.Sources[2].DownwardAPI.Items[0].Path != "namespace" ||
		proj.Sources[2].DownwardAPI.Items[0].FieldRef.FieldPath != "metadata.namespace" {
		t.Fatalf("kube-api-token projection = %#v", kube.Projected)
	}
	// proctor-token is audience-scoped to the proctor audience.
	pt, _ := volumeByName(vs, VolumeNameProctorToken)
	sat := pt.Projected.Sources[0].ServiceAccountToken
	if sat == nil || sat.Audience != DefaultProctorTokenAudience {
		t.Fatalf("proctor-token audience = %#v, want %s", sat, DefaultProctorTokenAudience)
	}
	// proctor-ca defaults to the DefaultProctorCAConfigMapName ConfigMap.
	pca, _ := volumeByName(vs, VolumeNameProctorCA)
	if pca.VolumeSource.ConfigMap == nil || pca.VolumeSource.ConfigMap.Name != DefaultProctorCAConfigMapName {
		t.Fatalf("proctor-ca volume = %#v", pca)
	}
}

// TestSidecarVolumesGateOn pins the gate-on delta: exactly the two gate
// volumes are added (SA token + SDS doc projection, gate CA ConfigMap); the
// rest of the set is unchanged.
func TestSidecarVolumesGateOn(t *testing.T) {
	gate := GateOptions{
		Address:     "egress-gate.gate-ns.svc.cluster.local:8443",
		CAConfigMap: "egress-gate-ca",
	}
	off := SidecarVolumes(SidecarOptions{
		BootstrapConfigMapName:     "bootstrap",
		ServerOptionsConfigMapName: "server-options-cm",
	})
	on := SidecarVolumes(SidecarOptions{
		BootstrapConfigMapName:     "bootstrap",
		ServerOptionsConfigMapName: "server-options-cm",
		Gate:                       gate,
	})
	if diff := diffStrings(volumeNames(off), volumeNames(on)); !reflect.DeepEqual(diff, []string{
		VolumeNameEgressGateToken, VolumeNameEgressGateCA,
	}) {
		t.Fatalf("gate-on delta = %#v, want the two gate volumes", diff)
	}
	tok, ok := volumeByName(on, VolumeNameEgressGateToken)
	if !ok {
		t.Fatal("gate-on must add egress-gate-token")
	}
	sat := tok.Projected.Sources[0].ServiceAccountToken
	if sat == nil || sat.Audience != DefaultEgressGateAudience || sat.Path != EgressGateTokenFile {
		t.Fatalf("gate token projection = %#v", sat)
	}
	cmProj := tok.Projected.Sources[1].ConfigMap
	if cmProj == nil || cmProj.Name != "bootstrap" ||
		!reflect.DeepEqual(cmProj.Items, []corev1.KeyToPath{{Key: EgressGateSDSFile, Path: EgressGateSDSFile}}) {
		t.Fatalf("gate SDS projection = %#v", cmProj)
	}
	ca, _ := volumeByName(on, VolumeNameEgressGateCA)
	if ca.VolumeSource.ConfigMap == nil || ca.VolumeSource.ConfigMap.Name != "egress-gate-ca" ||
		!reflect.DeepEqual(ca.VolumeSource.ConfigMap.Items, []corev1.KeyToPath{{Key: EgressGateCAFile, Path: EgressGateCAFile}}) {
		t.Fatalf("gate CA volume = %#v", ca)
	}
	// A configured Audience override rides the projection.
	on = SidecarVolumes(SidecarOptions{
		Gate: GateOptions{Address: "gate.example.com:8443", CAConfigMap: "ca", Audience: "custom-audience"},
	})
	tok, _ = volumeByName(on, VolumeNameEgressGateToken)
	if got := tok.Projected.Sources[0].ServiceAccountToken.Audience; got != "custom-audience" {
		t.Fatalf("gate token audience = %q, want the override", got)
	}
}

// TestSidecarVolumesTCPVariant pins that the TCP ext_proc opt-out drops the
// extproc emptyDir (no socket exists).
func TestSidecarVolumesTCPVariant(t *testing.T) {
	vs := SidecarVolumes(SidecarOptions{ExtProcTCP: true})
	if containsString(volumeNames(vs), VolumeNameDecisionPointExtProc) {
		t.Fatalf("TCP opt-out must not emit the extproc volume: %#v", volumeNames(vs))
	}
}

func diffStrings(a, b []string) []string {
	var out []string
	bSet := map[string]bool{}
	for _, x := range b {
		bSet[x] = true
	}
	for _, x := range a {
		if !bSet[x] {
			out = append(out, x)
		}
	}
	// entries in b not in a
	aSet := map[string]bool{}
	for _, x := range a {
		aSet[x] = true
	}
	for _, x := range b {
		if !aSet[x] {
			out = append(out, x)
		}
	}
	return out
}
