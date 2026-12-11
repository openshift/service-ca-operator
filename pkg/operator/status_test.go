package operator

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"

	configv1 "github.com/openshift/api/config/v1"
	operatorv1 "github.com/openshift/api/operator/v1"
	"github.com/openshift/library-go/pkg/operator/status"
)

const testDeploymentName = "service-ca"

func int32Ptr(i int32) *int32 {
	return &i
}

func deploymentWithStatus(replicas int32, status appsv1.DeploymentStatus) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: testDeploymentName, Generation: 1},
		Spec:       appsv1.DeploymentSpec{Replicas: int32Ptr(replicas)},
		Status:     status,
	}
}

// completeDeployment is a deployment whose every replica is available and
// updated, with no previous instances remaining.
func completeDeployment() *appsv1.Deployment {
	return deploymentWithStatus(1, appsv1.DeploymentStatus{
		ObservedGeneration: 1,
		Replicas:           1,
		UpdatedReplicas:    1,
		AvailableReplicas:  1,
	})
}

// creatingDeployment has no previous instances and at least one available and
// updated replica, but not yet every expected replica.
func creatingDeployment() *appsv1.Deployment {
	return deploymentWithStatus(2, appsv1.DeploymentStatus{
		ObservedGeneration: 1,
		Replicas:           1,
		UpdatedReplicas:    1,
		AvailableReplicas:  1,
	})
}

// updatingDeployment still has a replica remaining from a previous version.
func updatingDeployment() *appsv1.Deployment {
	return deploymentWithStatus(1, appsv1.DeploymentStatus{
		ObservedGeneration: 1,
		Replicas:           1,
		UpdatedReplicas:    0,
		AvailableReplicas:  1,
	})
}

func deploymentList(deployments ...*appsv1.Deployment) *appsv1.DeploymentList {
	items := []appsv1.Deployment{}
	for _, deployment := range deployments {
		items = append(items, *deployment)
	}
	return &appsv1.DeploymentList{Items: items}
}

func findCondition(conditions []operatorv1.OperatorCondition, conditionType string) *operatorv1.OperatorCondition {
	for i := range conditions {
		if conditions[i].Type == conditionType {
			return &conditions[i]
		}
	}
	return nil
}

// TestSyncStatusUpgradeHold verifies that a version mismatch between the
// operator version persisted in the ClusterOperator status and the version of
// the running process holds Progressing=True until the new version has landed
// and been confirmed by a subsequent sync (OCPBUGS-86819). The persisted
// version always enters through the real startup seeding path so a regression
// in the seeding cannot hide behind a hand-loaded getter.
func TestSyncStatusUpgradeHold(t *testing.T) {
	const (
		previousVersion = "4.21.0-previous"
		currentVersion  = "4.22.0-current"
	)

	type syncExpectations struct {
		status  operatorv1.ConditionStatus
		reason  string
		message string
		version string
	}

	notFoundErr := apierrors.NewNotFound(schema.GroupResource{Group: "config.openshift.io", Resource: "clusteroperators"}, clusterOperatorName)

	testCases := []struct {
		name     string
		seed     *configv1.ClusterOperator // ClusterOperator the getter is seeded from at startup; nil means not found (install)
		seedErr  error
		deploy   *appsv1.Deployment
		expected []syncExpectations // one entry per consecutive sync
	}{
		{
			name:   "upgrade with deployments already complete keeps progressing true and lands the version together with it",
			seed:   clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: previousVersion}),
			deploy: completeDeployment(),
			expected: []syncExpectations{{
				status:  operatorv1.ConditionTrue,
				reason:  upgradeInProgressReason,
				message: "Progressing towards operator version " + currentVersion,
				version: currentVersion,
			}},
		},
		{
			name:   "upgrade progressing ends on the confirming sync after the version lands",
			seed:   clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: previousVersion}),
			deploy: completeDeployment(),
			expected: []syncExpectations{
				{
					status:  operatorv1.ConditionTrue,
					reason:  upgradeInProgressReason,
					message: "Progressing towards operator version " + currentVersion,
					version: currentVersion,
				},
				{
					status:  operatorv1.ConditionFalse,
					reason:  "ManagedDeploymentsCompleteAndUpdated",
					message: "All service-ca-operator deployments updated",
					version: currentVersion,
				},
			},
		},
		{
			name:    "install with deployments complete reports progressing false and lands the version",
			seedErr: notFoundErr,
			deploy:  completeDeployment(),
			expected: []syncExpectations{{
				status:  operatorv1.ConditionFalse,
				reason:  "ManagedDeploymentsCompleteAndUpdated",
				message: "All service-ca-operator deployments updated",
				version: currentVersion,
			}},
		},
		{
			name:    "install while replicas are still creating reports progressing true",
			seedErr: notFoundErr,
			deploy:  creatingDeployment(),
			expected: []syncExpectations{{
				status:  operatorv1.ConditionTrue,
				reason:  "ManagedDeploymentsAvailableAndUpdated",
				message: "\nservice-ca is creating replicas.",
				version: currentVersion,
			}},
		},
		{
			name:   "upgrade with an operand roll in flight reports the deployment reason and does not land the version",
			seed:   clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: previousVersion}),
			deploy: updatingDeployment(),
			expected: []syncExpectations{{
				status:  operatorv1.ConditionTrue,
				reason:  "ManagedDeploymentsAvailable",
				message: "\nservice-ca is updating",
				version: previousVersion,
			}},
		},
		{
			name:   "restart after the version landed does not report progressing",
			seed:   clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: currentVersion}),
			deploy: completeDeployment(),
			expected: []syncExpectations{{
				status:  operatorv1.ConditionFalse,
				reason:  "ManagedDeploymentsCompleteAndUpdated",
				message: "All service-ca-operator deployments updated",
				version: currentVersion,
			}},
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(operatorVersionEnvName, currentVersion)

			versionGetter := status.NewVersionGetter()
			seedVersionGetter(context.Background(), &fakeClusterOperatorClient{clusterOperator: test.seed, err: test.seedErr}, versionGetter)

			syncOperator := &serviceCAOperator{versionGetter: versionGetter}
			deployments := deploymentList(test.deploy)
			targetNames := sets.NewString(testDeploymentName)

			for sync, expected := range test.expected {
				operatorConfigCopy := &operatorv1.ServiceCA{}
				syncOperator.syncStatus(operatorConfigCopy, deployments, targetNames)

				progressing := findCondition(operatorConfigCopy.Status.Conditions, operatorv1.OperatorStatusTypeProgressing)
				if progressing == nil {
					t.Fatalf("sync %d: no Progressing condition was set", sync+1)
				}
				if progressing.Status != expected.status {
					t.Errorf("sync %d: expected Progressing=%s, got %s", sync+1, expected.status, progressing.Status)
				}
				if progressing.Reason != expected.reason {
					t.Errorf("sync %d: expected Progressing reason %q, got %q", sync+1, expected.reason, progressing.Reason)
				}
				if progressing.Message != expected.message {
					t.Errorf("sync %d: expected Progressing message %q, got %q", sync+1, expected.message, progressing.Message)
				}
				available := findCondition(operatorConfigCopy.Status.Conditions, operatorv1.OperatorStatusTypeAvailable)
				if available == nil || available.Status != operatorv1.ConditionTrue {
					t.Errorf("sync %d: expected Available=True, got %+v", sync+1, available)
				}
				if version := versionGetter.GetVersions()["operator"]; version != expected.version {
					t.Errorf("sync %d: expected reported operator version %q, got %q", sync+1, expected.version, version)
				}
			}
		})
	}
}
