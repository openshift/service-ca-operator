package operator

import (
	"context"
	"errors"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/tools/cache"

	configv1 "github.com/openshift/api/config/v1"
	operatorv1 "github.com/openshift/api/operator/v1"
	configv1listers "github.com/openshift/client-go/config/listers/config/v1"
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

// clusterOperatorIndexer backs a real ClusterOperator lister with the given
// objects, so the code under test reads through the same lister it uses in
// production.
func clusterOperatorIndexer(clusterOperators ...*configv1.ClusterOperator) cache.Indexer {
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	for _, clusterOperator := range clusterOperators {
		if clusterOperator != nil {
			if err := indexer.Add(clusterOperator); err != nil {
				panic(err)
			}
		}
	}
	return indexer
}

// publishedClusterOperator models what the library-go status controller writes
// to clusteroperator/service-ca after a sync: the Progressing condition this
// operator produced, beside whatever version the version getter now reports.
//
// The reason is deliberately mangled the way that controller mangles it when
// it unions conditions from several sources. The hold must key off
// Progressing=True beside the old version, never off the reason surviving.
func publishedClusterOperator(version string, progressing *operatorv1.OperatorCondition) *configv1.ClusterOperator {
	clusterOperator := &configv1.ClusterOperator{
		ObjectMeta: metav1.ObjectMeta{Name: clusterOperatorName},
	}
	if version != "" {
		clusterOperator.Status.Versions = []configv1.OperandVersion{{Name: "operator", Version: version}}
	}
	if progressing != nil {
		clusterOperator.Status.Conditions = []configv1.ClusterOperatorStatusCondition{{
			Type:    configv1.OperatorProgressing,
			Status:  configv1.ConditionStatus(progressing.Status),
			Reason:  "_" + progressing.Reason,
			Message: progressing.Message,
		}}
	}
	return clusterOperator
}

// TestSyncStatusUpgradeHold verifies that a version mismatch between the
// operator version persisted in the ClusterOperator status and the version of
// the running process holds Progressing=True until a previous sync's hold
// condition is confirmed persisted in the operator config; only then does the
// new version land together with it, and once the versions match the sync
// reports Progressing=False (OCPBUGS-86819). The persisted version always
// enters through the real startup seeding path so a regression in the seeding
// cannot hide behind a hand-loaded getter, and each sync observes the previous
// sync's conditions the way the informer does.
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
		// persisted reports whether this sync's status write is observed by
		// the next sync. A false value models a failed write (or an informer
		// that has not caught up): the next sync must retry the hold instead
		// of advancing the version.
		persisted bool
	}

	notFoundErr := apierrors.NewNotFound(schema.GroupResource{Group: "config.openshift.io", Resource: "clusteroperators"}, clusterOperatorName)

	testCases := []struct {
		name    string
		seed    *configv1.ClusterOperator // ClusterOperator the getter is seeded from at startup; nil means not found (install)
		seedErr error
		// published overrides the ClusterOperator the lister serves before the
		// first sync. Defaults to seed, which is what the cluster really holds
		// at startup; set it when the two must differ.
		published   *configv1.ClusterOperator
		noPublished bool // serve no ClusterOperator at all, even when seed is set
		deploy      *appsv1.Deployment
		expected    []syncExpectations // one entry per consecutive sync
	}{
		{
			name:   "upgrade with deployments already complete holds progressing true without landing the version",
			seed:   clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: previousVersion}),
			deploy: completeDeployment(),
			expected: []syncExpectations{{
				status:    operatorv1.ConditionTrue,
				reason:    upgradeInProgressReason,
				message:   "Progressing towards operator version " + currentVersion,
				version:   previousVersion,
				persisted: true,
			}},
		},
		{
			name:   "upgrade lands the version once the hold condition is confirmed, then reports false",
			seed:   clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: previousVersion}),
			deploy: completeDeployment(),
			expected: []syncExpectations{
				{
					status:    operatorv1.ConditionTrue,
					reason:    upgradeInProgressReason,
					message:   "Progressing towards operator version " + currentVersion,
					version:   previousVersion,
					persisted: true,
				},
				{
					status:    operatorv1.ConditionTrue,
					reason:    upgradeInProgressReason,
					message:   "Progressing towards operator version " + currentVersion,
					version:   currentVersion,
					persisted: true,
				},
				{
					status:    operatorv1.ConditionFalse,
					reason:    "ManagedDeploymentsCompleteAndUpdated",
					message:   "All service-ca-operator deployments updated",
					version:   currentVersion,
					persisted: true,
				},
			},
		},
		{
			name:   "a failed status write retries the hold instead of landing the version",
			seed:   clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: previousVersion}),
			deploy: completeDeployment(),
			expected: []syncExpectations{
				{
					status:    operatorv1.ConditionTrue,
					reason:    upgradeInProgressReason,
					message:   "Progressing towards operator version " + currentVersion,
					version:   previousVersion,
					persisted: false, // the write never lands
				},
				{
					status:    operatorv1.ConditionTrue,
					reason:    upgradeInProgressReason,
					message:   "Progressing towards operator version " + currentVersion,
					version:   previousVersion,
					persisted: true,
				},
				{
					status:    operatorv1.ConditionTrue,
					reason:    upgradeInProgressReason,
					message:   "Progressing towards operator version " + currentVersion,
					version:   currentVersion,
					persisted: true,
				},
				{
					status:    operatorv1.ConditionFalse,
					reason:    "ManagedDeploymentsCompleteAndUpdated",
					message:   "All service-ca-operator deployments updated",
					version:   currentVersion,
					persisted: true,
				},
			},
		},
		{
			// A Progressing=True this process did not write - the startup
			// flare's, or the outgoing process's operand roll - must not
			// release the hold. The status controller republishes that field
			// from the operator config, so a borrowed True can be withdrawn
			// from under the version.
			name:      "a published hold this process did not set does not land the version",
			seed:      clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: previousVersion}),
			published: publishedClusterOperator(previousVersion, &operatorv1.OperatorCondition{Status: operatorv1.ConditionTrue, Reason: upgradeInProgressReason}),
			deploy:    completeDeployment(),
			expected: []syncExpectations{
				{
					status:    operatorv1.ConditionTrue,
					reason:    upgradeInProgressReason,
					message:   "Progressing towards operator version " + currentVersion,
					version:   previousVersion, // held: this process has not persisted its own hold yet
					persisted: true,
				},
				{
					status:    operatorv1.ConditionTrue,
					reason:    upgradeInProgressReason,
					message:   "Progressing towards operator version " + currentVersion,
					version:   currentVersion,
					persisted: true,
				},
				{
					status:    operatorv1.ConditionFalse,
					reason:    "ManagedDeploymentsCompleteAndUpdated",
					message:   "All service-ca-operator deployments updated",
					version:   currentVersion,
					persisted: true,
				},
			},
		},
		{
			name:    "install with deployments complete reports progressing false and lands the version",
			seedErr: notFoundErr,
			deploy:  completeDeployment(),
			expected: []syncExpectations{{
				status:    operatorv1.ConditionFalse,
				reason:    "ManagedDeploymentsCompleteAndUpdated",
				message:   "All service-ca-operator deployments updated",
				version:   currentVersion,
				persisted: true,
			}},
		},
		{
			name:    "install while replicas are still creating reports progressing true",
			seedErr: notFoundErr,
			deploy:  creatingDeployment(),
			expected: []syncExpectations{{
				status:    operatorv1.ConditionTrue,
				reason:    "ManagedDeploymentsAvailableAndUpdated",
				message:   "\nservice-ca is creating replicas.",
				version:   currentVersion,
				persisted: true,
			}},
		},
		{
			name:   "upgrade with an operand roll in flight reports the deployment reason and does not land the version",
			seed:   clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: previousVersion}),
			deploy: updatingDeployment(),
			expected: []syncExpectations{{
				status:    operatorv1.ConditionTrue,
				reason:    "ManagedDeploymentsAvailable",
				message:   "\nservice-ca is updating",
				version:   previousVersion,
				persisted: true,
			}},
		},
		{
			name:   "restart after the version landed does not report progressing",
			seed:   clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: currentVersion}),
			deploy: completeDeployment(),
			expected: []syncExpectations{{
				status:    operatorv1.ConditionFalse,
				reason:    "ManagedDeploymentsCompleteAndUpdated",
				message:   "All service-ca-operator deployments updated",
				version:   currentVersion,
				persisted: true,
			}},
		},
		{
			// The deployment-rollout branch advertises Progressing=True too, so
			// it is subject to the same hold: landing the version in the same
			// sync would close the window before anything observed it.
			name:   "upgrade while replicas are still creating holds the version until the rollout is published",
			seed:   clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: previousVersion}),
			deploy: creatingDeployment(),
			expected: []syncExpectations{
				{
					status:    operatorv1.ConditionTrue,
					reason:    "ManagedDeploymentsAvailableAndUpdated",
					message:   "\nservice-ca is creating replicas.",
					version:   previousVersion,
					persisted: true,
				},
				{
					status:    operatorv1.ConditionTrue,
					reason:    "ManagedDeploymentsAvailableAndUpdated",
					message:   "\nservice-ca is creating replicas.",
					version:   currentVersion,
					persisted: true,
				},
			},
		},
		{
			// A failed startup read must not be mistaken for a fresh install:
			// that silently disables the hold for the life of the process.
			name:      "a failed seed read is resolved from the cache and still holds the upgrade",
			seedErr:   errors.New("transient read failure"),
			published: clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: previousVersion}),
			deploy:    completeDeployment(),
			expected: []syncExpectations{
				{
					status:    operatorv1.ConditionTrue,
					reason:    upgradeInProgressReason,
					message:   "Progressing towards operator version " + currentVersion,
					version:   previousVersion,
					persisted: true,
				},
				{
					status:    operatorv1.ConditionTrue,
					reason:    upgradeInProgressReason,
					message:   "Progressing towards operator version " + currentVersion,
					version:   currentVersion,
					persisted: true,
				},
				{
					status:    operatorv1.ConditionFalse,
					reason:    "ManagedDeploymentsCompleteAndUpdated",
					message:   "All service-ca-operator deployments updated",
					version:   currentVersion,
					persisted: true,
				},
			},
		},
		{
			name:        "a failed seed read with no cluster operator is a genuine install",
			seedErr:     errors.New("transient read failure"),
			noPublished: true,
			deploy:      completeDeployment(),
			expected: []syncExpectations{{
				status:    operatorv1.ConditionFalse,
				reason:    "ManagedDeploymentsCompleteAndUpdated",
				message:   "All service-ca-operator deployments updated",
				version:   currentVersion,
				persisted: true,
			}},
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(operatorVersionEnvName, currentVersion)

			versionGetter := status.NewVersionGetter()
			resolved := seedVersionGetter(context.Background(), seedReadTimeout, &fakeClusterOperatorClient{clusterOperator: test.seed, err: test.seedErr}, versionGetter)

			// What the lister serves before the first sync: the cluster holds
			// whatever the previous process published, which is the object the
			// startup read saw unless the case says otherwise.
			published := test.published
			if published == nil && !test.noPublished {
				published = test.seed
			}
			indexer := clusterOperatorIndexer(published)

			syncOperator := &serviceCAOperator{
				versionGetter:         versionGetter,
				clusterOperatorLister: configv1listers.NewClusterOperatorLister(indexer),
				versionSeedUnresolved: !resolved,
			}
			deployments := deploymentList(test.deploy)
			targetNames := sets.NewString(testDeploymentName)

			for sync, expected := range test.expected {
				produced := &operatorv1.ServiceCA{}
				syncOperator.resolveVersionSeed()
				versionBefore := versionGetter.GetVersions()["operator"]
				syncOperator.syncStatus(produced, deployments, targetNames)
				holdSet := heldForUpgrade(produced, versionBefore)

				progressing := findCondition(produced.Status.Conditions, operatorv1.OperatorStatusTypeProgressing)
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
				available := findCondition(produced.Status.Conditions, operatorv1.OperatorStatusTypeAvailable)
				if available == nil || available.Status != operatorv1.ConditionTrue {
					t.Errorf("sync %d: expected Available=True, got %+v", sync+1, available)
				}
				if version := versionGetter.GetVersions()["operator"]; version != expected.version {
					t.Errorf("sync %d: expected reported operator version %q, got %q", sync+1, expected.version, version)
				}

				// Sync records the hold only when the status write lands; a
				// failed write leaves the record clear.
				syncOperator.holdPersisted = holdSet && expected.persisted

				if expected.persisted {
					// The status controller republishes the ClusterOperator
					// from this sync's conditions and the current version.
					next := publishedClusterOperator(versionGetter.GetVersions()["operator"], progressing)
					if err := indexer.Add(next); err != nil {
						t.Fatalf("sync %d: failed to publish the ClusterOperator: %v", sync+1, err)
					}
				}
			}
		})
	}
}
