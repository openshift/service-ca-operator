package operator

import (
	"context"
	"fmt"
	"testing"

	configv1 "github.com/openshift/api/config/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/clock"

	configv1client "github.com/openshift/client-go/config/clientset/versioned/typed/config/v1"
	configv1helpers "github.com/openshift/library-go/pkg/config/clusteroperator/v1helpers"
)

// fakeInfrastructureClient serves a fixed Infrastructure (or error) through the
// real typed getter interface used by the production code paths under test.
type fakeInfrastructureClient struct {
	configv1client.InfrastructureInterface
	infrastructure *configv1.Infrastructure
	err            error
}

func (f *fakeInfrastructureClient) Get(ctx context.Context, name string, opts metav1.GetOptions) (*configv1.Infrastructure, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.infrastructure.DeepCopy(), nil
}

// fakeClusterOperatorWriter serves and records ClusterOperator status updates
// through the real typed interface used by the production code paths under
// test, optionally failing UpdateStatus the first n calls with given errors.
// When a failed update is a conflict and conflictWinner is set, subsequent
// reads serve that object, modeling the concurrent writer that won the race
// behind the conflict.
type fakeClusterOperatorWriter struct {
	configv1client.ClusterOperatorInterface
	clusterOperator *configv1.ClusterOperator
	getErr          error
	updateErrs      []error
	conflictWinner  *configv1.ClusterOperator
	updates         []*configv1.ClusterOperator
}

func (f *fakeClusterOperatorWriter) Get(ctx context.Context, name string, opts metav1.GetOptions) (*configv1.ClusterOperator, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	return f.clusterOperator.DeepCopy(), nil
}

func (f *fakeClusterOperatorWriter) UpdateStatus(ctx context.Context, clusterOperator *configv1.ClusterOperator, opts metav1.UpdateOptions) (*configv1.ClusterOperator, error) {
	f.updates = append(f.updates, clusterOperator.DeepCopy())
	if len(f.updateErrs) > 0 {
		err := f.updateErrs[0]
		f.updateErrs = f.updateErrs[1:]
		if apierrors.IsConflict(err) && f.conflictWinner != nil {
			f.clusterOperator = f.conflictWinner.DeepCopy()
		}
		return nil, err
	}
	f.clusterOperator = clusterOperator.DeepCopy()
	return clusterOperator.DeepCopy(), nil
}

func infrastructureWithTopology(topology configv1.TopologyMode) *configv1.Infrastructure {
	return &configv1.Infrastructure{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Status:     configv1.InfrastructureStatus{ControlPlaneTopology: topology},
	}
}

func singleNodeInfra() *configv1.Infrastructure {
	return infrastructureWithTopology(configv1.SingleReplicaTopologyMode)
}

// reportedClusterOperator is a ClusterOperator as the status controller leaves
// it after a completed sync at the given operator version.
func reportedClusterOperator(operatorVersion string) *configv1.ClusterOperator {
	clusterOperator := clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: operatorVersion})
	clusterOperator.Status.Conditions = []configv1.ClusterOperatorStatusCondition{
		{
			Type:               configv1.OperatorAvailable,
			Status:             configv1.ConditionTrue,
			Reason:             "AsExpected",
			LastTransitionTime: metav1.Now(),
		},
		{
			Type:               configv1.OperatorProgressing,
			Status:             configv1.ConditionFalse,
			Reason:             "ManagedDeploymentsCompleteAndUpdated",
			Message:            "All service-ca-operator deployments updated",
			LastTransitionTime: metav1.Now(),
		},
	}
	return clusterOperator
}

func conflictErr() error {
	return apierrors.NewConflict(schema.GroupResource{Group: "config.openshift.io", Resource: "clusteroperators"}, clusterOperatorName, fmt.Errorf("the object has been modified"))
}

func notFoundErr() error {
	return apierrors.NewNotFound(schema.GroupResource{Group: "config.openshift.io", Resource: "clusteroperators"}, clusterOperatorName)
}

func TestReportUpgradeProgress(t *testing.T) {
	const (
		currentVersion  = "4.22.0-current"
		previousVersion = "4.21.0-previous"
	)

	flareMessage := fmt.Sprintf("service-ca-operator is being updated to %s; status update pending new leader", currentVersion)

	testCases := []struct {
		name           string
		infra          *configv1.Infrastructure
		infraErr       error
		operatorVer    string
		co             *configv1.ClusterOperator
		coGetErr       error
		updateErrs     []error
		conflictWinner *configv1.ClusterOperator
		expectErr      bool
		expectWrites   int
	}{
		{
			name:         "single-node upgrade flares progressing true",
			infra:        singleNodeInfra(),
			operatorVer:  currentVersion,
			co:           reportedClusterOperator(previousVersion),
			expectWrites: 1,
		},
		{
			name:        "highly-available topology does not flare",
			infra:       infrastructureWithTopology(configv1.HighlyAvailableTopologyMode),
			operatorVer: currentVersion,
			co:          reportedClusterOperator(previousVersion),
		},
		{
			name:        "empty topology does not flare",
			infra:       infrastructureWithTopology(""),
			operatorVer: currentVersion,
			co:          reportedClusterOperator(previousVersion),
		},
		{
			name:        "matching operator version does not flare",
			infra:       singleNodeInfra(),
			operatorVer: currentVersion,
			co:          reportedClusterOperator(currentVersion),
		},
		{
			name:        "fresh install without persisted versions does not flare",
			infra:       singleNodeInfra(),
			operatorVer: currentVersion,
			co:          reportedClusterOperator(""),
		},
		{
			name:        "fresh install without the cluster operator does not flare",
			infra:       singleNodeInfra(),
			operatorVer: currentVersion,
			coGetErr:    notFoundErr(),
		},
		{
			name:        "transient cluster operator read error does not flare",
			infra:       singleNodeInfra(),
			operatorVer: currentVersion,
			coGetErr:    fmt.Errorf("transient read failure"),
		},
		{
			name:        "infrastructure read error does not flare",
			infraErr:    fmt.Errorf("transient read failure"),
			operatorVer: currentVersion,
			co:          reportedClusterOperator(previousVersion),
		},
		{
			name:        "missing operator version does not flare",
			infra:       singleNodeInfra(),
			operatorVer: "",
			co:          reportedClusterOperator(previousVersion),
		},
		{
			name:        "already flared cluster operator is not rewritten",
			infra:       singleNodeInfra(),
			operatorVer: currentVersion,
			co: func() *configv1.ClusterOperator {
				clusterOperator := reportedClusterOperator(previousVersion)
				clusterOperator.Status.Conditions[1] = configv1.ClusterOperatorStatusCondition{
					Type:    configv1.OperatorProgressing,
					Status:  configv1.ConditionTrue,
					Reason:  upgradeInProgressReason,
					Message: flareMessage,
				}
				return clusterOperator
			}(),
		},
		{
			name:         "conflict is retried",
			infra:        singleNodeInfra(),
			operatorVer:  currentVersion,
			co:           reportedClusterOperator(previousVersion),
			updateErrs:   []error{conflictErr()},
			expectWrites: 2,
		},
		{
			name:           "conflict retry stops when a concurrent writer lands the running version",
			infra:          singleNodeInfra(),
			operatorVer:    currentVersion,
			co:             reportedClusterOperator(previousVersion),
			updateErrs:     []error{conflictErr()},
			conflictWinner: reportedClusterOperator(currentVersion),
			expectWrites:   1,
		},
		{
			name:           "conflict retry stops when a concurrent writer clears the stored version",
			infra:          singleNodeInfra(),
			operatorVer:    currentVersion,
			co:             reportedClusterOperator(previousVersion),
			updateErrs:     []error{conflictErr()},
			conflictWinner: reportedClusterOperator(""),
			expectWrites:   1,
		},
		{
			name:         "persistent conflict returns an error",
			infra:        singleNodeInfra(),
			operatorVer:  currentVersion,
			co:           reportedClusterOperator(previousVersion),
			updateErrs:   []error{conflictErr(), conflictErr(), conflictErr()},
			expectErr:    true,
			expectWrites: 3,
		},
		{
			name:         "non-conflict update failure is returned without retry",
			infra:        singleNodeInfra(),
			operatorVer:  currentVersion,
			co:           reportedClusterOperator(previousVersion),
			updateErrs:   []error{fmt.Errorf("permission denied")},
			expectErr:    true,
			expectWrites: 1,
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			clusterOperators := &fakeClusterOperatorWriter{
				clusterOperator: test.co,
				getErr:          test.coGetErr,
				updateErrs:      test.updateErrs,
				conflictWinner:  test.conflictWinner,
			}
			infrastructures := &fakeInfrastructureClient{infrastructure: test.infra, err: test.infraErr}

			err := ReportUpgradeProgress(context.Background(), clusterOperators, infrastructures, test.operatorVer, clock.RealClock{})

			if test.expectErr && err == nil {
				t.Errorf("expected an error, got none")
			}
			if !test.expectErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(clusterOperators.updates) != test.expectWrites {
				t.Fatalf("expected %d status writes, got %d", test.expectWrites, len(clusterOperators.updates))
			}
			if len(clusterOperators.updates) > 0 {
				updated := clusterOperators.updates[len(clusterOperators.updates)-1]
				progressing := configv1helpers.FindStatusCondition(updated.Status.Conditions, configv1.OperatorProgressing)
				if progressing == nil {
					t.Fatalf("no Progressing condition was set")
				}
				if progressing.Status != configv1.ConditionTrue {
					t.Errorf("expected Progressing=True, got %s", progressing.Status)
				}
				if progressing.Reason != upgradeInProgressReason || progressing.Message != flareMessage {
					t.Errorf("expected Progressing reason %q and message %q, got %q and %q",
						upgradeInProgressReason, flareMessage, progressing.Reason, progressing.Message)
				}
				available := configv1helpers.FindStatusCondition(updated.Status.Conditions, configv1.OperatorAvailable)
				if available == nil || available.Status != configv1.ConditionTrue || available.Reason != "AsExpected" {
					t.Errorf("expected the Available condition to be left untouched, got %+v", available)
				}
				if len(updated.Status.Versions) != 1 || updated.Status.Versions[0].Version != previousVersion {
					t.Errorf("expected the stored versions to be left untouched, got %+v", updated.Status.Versions)
				}
			}
		})
	}
}
