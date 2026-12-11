package operator

import (
	"context"
	"fmt"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	configv1client "github.com/openshift/client-go/config/clientset/versioned/typed/config/v1"
	configv1helpers "github.com/openshift/library-go/pkg/config/clusteroperator/v1helpers"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/klog/v2"
	"k8s.io/utils/clock"
)

const (
	// The flare sits on the process startup path, before the process becomes
	// leader and starts serving: keep it strictly bounded so it can never delay
	// or block operator startup.
	upgradeProgressFlareBudget   = 5 * time.Second
	upgradeProgressFlareAttempts = 3
	upgradeProgressFlareBackoff  = 200 * time.Millisecond
)

// ReportUpgradeProgress sets Progressing=True on the service-ca
// ClusterOperator when this process is a replacement pod of an in-flight
// single-node upgrade. It is meant to run once at operator startup, before the
// process begins campaigning for leadership: during the following
// leader-election takeover (up to ~5.5 minutes on single-node clusters, when
// the previous lease expires non-gracefully), nobody writes the
// ClusterOperator, leaving the upgrade invisible to the cluster version
// operator and to the upgrade invariants (OCPBUGS-86819).
//
// The status write happens only when every guard holds: the deployment reports
// an operator version, the control plane topology is single-replica, the
// ClusterOperator exists, and the operator version it persists is not empty
// (anything else is an install) and differs from the version of this process
// (a matching version is a plain restart). Guard failures are skipped by
// logging, so they can neither block startup nor write conditions; only
// status updates that keep failing surface an error, which callers are
// expected to log and ignore.
func ReportUpgradeProgress(ctx context.Context, clusterOperators configv1client.ClusterOperatorInterface, infrastructures configv1client.InfrastructureInterface, operatorVersion string, clock clock.PassiveClock) error {
	if operatorVersion == "" {
		klog.V(2).Infof("Upgrade progress flare skipped: the deployment reports no operator version")
		return nil
	}

	flareCtx, cancel := context.WithTimeout(ctx, upgradeProgressFlareBudget)
	defer cancel()

	infrastructure, err := infrastructures.Get(flareCtx, "cluster", metav1.GetOptions{})
	if err != nil {
		klog.Warningf("Upgrade progress flare skipped: unable to read the infrastructure: %v", err)
		return nil
	}
	// With more control-plane replicas a surviving leader keeps reporting status
	// through the operator roll, and the syncStatus hold covers the remainder
	// after the takeover; only a single-node roll leaves a no-writer dead zone.
	if infrastructure.Status.ControlPlaneTopology != configv1.SingleReplicaTopologyMode {
		return nil
	}

	clusterOperator, err := clusterOperators.Get(flareCtx, clusterOperatorName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		// A missing ClusterOperator is a fresh install: the usual status flow
		// reports it from the first completed sync.
		return nil
	}
	if err != nil {
		klog.Warningf("Upgrade progress flare skipped: unable to read clusteroperator/%s: %v", clusterOperatorName, err)
		return nil
	}
	storedVersion := persistedOperatorVersion(clusterOperator)
	if storedVersion == "" || storedVersion == operatorVersion {
		// No persisted version yet means install; a matching version means a
		// restart of an already upgraded operator.
		return nil
	}

	return setUpgradeProgressing(flareCtx, clusterOperators, clusterOperator, operatorVersion, clock)
}

// setUpgradeProgressing writes Progressing=True (and nothing else) to the
// ClusterOperator, re-reading between conflict retries so the write carries a
// fresh resourceVersion.
func setUpgradeProgressing(ctx context.Context, clusterOperators configv1client.ClusterOperatorInterface, clusterOperator *configv1.ClusterOperator, operatorVersion string, clock clock.PassiveClock) error {
	message := fmt.Sprintf("service-ca-operator is being updated to %s; status update pending new leader", operatorVersion)

	var lastErr error
	for attempt := 1; attempt <= upgradeProgressFlareAttempts; attempt++ {
		if upgradeProgressingReported(clusterOperator, message) {
			// A previous flare already reported this upgrade; writing the same
			// content again would only bump the resourceVersion.
			klog.Infof("Upgrade progress flare: clusteroperator/%s already reports Progressing=True (%s)", clusterOperatorName, upgradeInProgressReason)
			return nil
		}

		updated := clusterOperator.DeepCopy()
		configv1helpers.SetStatusCondition(&updated.Status.Conditions, configv1.ClusterOperatorStatusCondition{
			Type:    configv1.OperatorProgressing,
			Status:  configv1.ConditionTrue,
			Reason:  upgradeInProgressReason,
			Message: message,
		}, clock)

		_, err := clusterOperators.UpdateStatus(ctx, updated, metav1.UpdateOptions{})
		if err == nil {
			klog.Infof("Upgrade progress flare: clusteroperator/%s set to Progressing=True (%s) before leader election; progressing towards operator version %s",
				clusterOperatorName, upgradeInProgressReason, operatorVersion)
			return nil
		}
		lastErr = err
		if !apierrors.IsConflict(err) || attempt == upgradeProgressFlareAttempts {
			break
		}
		select {
		case <-time.After(upgradeProgressFlareBackoff):
		case <-ctx.Done():
			return fmt.Errorf("unable to set Progressing=True on clusteroperator/%s before leader election: %w", clusterOperatorName, lastErr)
		}
		// Drop the stale resourceVersion before retrying the conflict.
		clusterOperator, err = clusterOperators.Get(ctx, clusterOperatorName, metav1.GetOptions{})
		if err != nil {
			lastErr = err
			break
		}
		// The conflict proves another writer is active: re-check that the upgrade
		// is still in flight, so a writer that finished or reverted the operator
		// roll cannot leave a stale flare behind. OCPBUGS-86819.
		if persisted := persistedOperatorVersion(clusterOperator); persisted == "" || persisted == operatorVersion {
			klog.Infof("Upgrade progress flare skipped after a conflicting status update: clusteroperator/%s now reports operator version %q", clusterOperatorName, persisted)
			return nil
		}
	}
	return fmt.Errorf("unable to set Progressing=True on clusteroperator/%s before leader election: %w", clusterOperatorName, lastErr)
}

// upgradeProgressingReported is true when the ClusterOperator already carries
// the exact Progressing condition the flare would write.
func upgradeProgressingReported(clusterOperator *configv1.ClusterOperator, message string) bool {
	condition := configv1helpers.FindStatusCondition(clusterOperator.Status.Conditions, configv1.OperatorProgressing)
	return condition != nil &&
		condition.Status == configv1.ConditionTrue &&
		condition.Reason == upgradeInProgressReason &&
		condition.Message == message
}
