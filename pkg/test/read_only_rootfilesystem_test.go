package test

import (
	"os"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/openshift/service-ca-operator/bindata"
	"sigs.k8s.io/yaml"
)

func TestServiceCADeploymentsUseReadOnlyRootFilesystem(t *testing.T) {
	operatorManifest, err := os.ReadFile("../../manifests/05_deploy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ibmCloudManagedManifest, err := os.ReadFile("../../manifests/05_deploy-ibm-cloud-managed.yaml")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name          string
		manifest      []byte
		mainContainer string
	}{
		{name: "operator", manifest: operatorManifest, mainContainer: "service-ca-operator"},
		{name: "operator on IBM Cloud Managed", manifest: ibmCloudManagedManifest, mainContainer: "service-ca-operator"},
		{name: "service CA controller", manifest: bindata.MustAsset("assets/deployment.yaml"), mainContainer: "service-ca-controller"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var deployment appsv1.Deployment
			if err := yaml.Unmarshal(tt.manifest, &deployment); err != nil {
				t.Fatalf("failed to decode deployment: %v", err)
			}

			podSpec := deployment.Spec.Template.Spec
			if len(podSpec.Containers) == 0 {
				t.Fatal("deployment has no containers")
			}
			for _, container := range append(podSpec.InitContainers, podSpec.Containers...) {
				if container.SecurityContext == nil || container.SecurityContext.ReadOnlyRootFilesystem == nil || !*container.SecurityContext.ReadOnlyRootFilesystem {
					t.Errorf("container %q does not have readOnlyRootFilesystem enabled", container.Name)
				}
			}
			assertWritableTmpVolume(t, podSpec, tt.mainContainer)
		})
	}
}

func assertWritableTmpVolume(t *testing.T, podSpec corev1.PodSpec, containerName string) {
	t.Helper()
	for _, volume := range podSpec.Volumes {
		if volume.Name == "tmp" && volume.EmptyDir != nil {
			for _, container := range podSpec.Containers {
				if container.Name != containerName {
					continue
				}
				for _, mount := range container.VolumeMounts {
					if mount.Name == "tmp" && mount.MountPath == "/tmp" && !mount.ReadOnly {
						return
					}
				}
				t.Fatalf("container %q has no writable /tmp mount", containerName)
			}
			t.Fatalf("container %q was not found", containerName)
		}
	}
	t.Fatalf("deployment has no emptyDir volume mounted writable at /tmp")
}
