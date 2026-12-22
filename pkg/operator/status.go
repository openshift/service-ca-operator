package operator

import (
	"fmt"
	"os"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/sets"

	configv1 "github.com/openshift/api/config/v1"
	operatorv1 "github.com/openshift/api/operator/v1"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
)

// upgradeInProgressReason marks Progressing conditions that describe an operator
// upgrade rather than an operand rollout, mirroring cluster-olm-operator#173 so
// consumers see a consistent reason across operators (OCPBUGS-86819).
const upgradeInProgressReason = "UpgradeInProgress"

// persistedOperatorVersion returns the operator version carried in the
// ClusterOperator status, or "" when none has been persisted yet.
func persistedOperatorVersion(clusterOperator *configv1.ClusterOperator) string {
	for _, version := range clusterOperator.Status.Versions {
		if version.Name == "operator" {
			return version.Version
		}
	}
	return ""
}

// upgradeHoldPublished reports whether clusteroperator/service-ca has been
// observed reporting Progressing=True while it still carries storedVersion.
// syncStatus advances the version getter only once that holds, so the new
// version cannot reach the ClusterOperator without the upgrade window having
// been advertised there first (OCPBUGS-86819).
//
// The published ClusterOperator is what consumers and the upgrade invariant
// watch, so it is what has to show the window. Confirming against the operator
// config instead would only prove this operator's own input landed: the
// library-go status controller unions that input with other sources before
// republishing, so the version could still arrive beside a stale
// Progressing=False.
//
// The condition reason is deliberately not matched. That same union rewrites
// reasons when it merges them, so any Progressing=True published while the old
// version is still reported is the evidence this needs.
func (c *serviceCAOperator) upgradeHoldPublished(storedVersion string) bool {
	clusterOperator, err := c.clusterOperatorLister.Get(clusterOperatorName)
	if err != nil {
		return false
	}
	// Once the new version is published the window has closed, and a True seen
	// beside it says nothing about the upgrade this sync is holding for.
	if persistedOperatorVersion(clusterOperator) != storedVersion {
		return false
	}
	for _, condition := range clusterOperator.Status.Conditions {
		if condition.Type == configv1.OperatorProgressing {
			return condition.Status == configv1.ConditionTrue
		}
	}
	return false
}

// heldForUpgrade reports whether this sync reported Progressing=True while the
// stored operator version still differed from the running one.
//
// Only such a sync, once its status write lands, proves this process persisted
// the upgrade window itself. upgradeHoldPublished alone would also accept a
// Progressing=True this process neither set nor controls - the startup flare's
// own write, or the outgoing process's operand roll - and the status controller
// republishes that field from the operator config, so a borrowed True can be
// withdrawn from under the hold. OCPBUGS-86819.
func heldForUpgrade(operatorConfigCopy *operatorv1.ServiceCA, storedVersion string) bool {
	if storedVersion == "" || storedVersion == os.Getenv(operatorVersionEnvName) {
		return false
	}
	condition := v1helpers.FindOperatorCondition(operatorConfigCopy.Status.Conditions, operatorv1.OperatorStatusTypeProgressing)
	return condition != nil && condition.Status == operatorv1.ConditionTrue
}

// resolveVersionSeed retries the startup seed of the operator version.
//
// seedVersionGetter leaves the getter empty when its read fails, and an empty
// getter is indistinguishable from a fresh install: the upgrade hold is then
// disabled for the whole life of the process, precisely during an upgrade,
// when that read is most likely to fail or time out. Re-resolve from the
// informer cache instead, and only treat a missing stored version as a genuine
// install once a read has actually succeeded (OCPBUGS-86819).
func (c *serviceCAOperator) resolveVersionSeed() {
	if !c.versionSeedUnresolved {
		return
	}
	// A version this process already reported must never be rolled back to the
	// stored one: that would re-arm the hold for an upgrade already finished.
	if c.versionGetter.GetVersions()["operator"] != "" {
		c.versionSeedUnresolved = false
		return
	}
	clusterOperator, err := c.clusterOperatorLister.Get(clusterOperatorName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			// No ClusterOperator at all: a genuine fresh install.
			c.versionSeedUnresolved = false
		}
		// Any other error leaves the seed unresolved so the next sync retries.
		return
	}
	if version := persistedOperatorVersion(clusterOperator); version != "" {
		c.versionGetter.SetVersion("operator", version)
	}
	c.versionSeedUnresolved = false
}

func setDegradedTrue(operatorConfig *operatorv1.ServiceCA, reason, message string) {
	v1helpers.SetOperatorCondition(&operatorConfig.Status.Conditions,
		operatorv1.OperatorCondition{
			Type:    operatorv1.OperatorStatusTypeDegraded,
			Status:  operatorv1.ConditionTrue,
			Reason:  reason,
			Message: message,
		})
}

func setDegradedFalse(operatorConfig *operatorv1.ServiceCA, reason string) {
	v1helpers.SetOperatorCondition(&operatorConfig.Status.Conditions,
		operatorv1.OperatorCondition{
			Type:   operatorv1.OperatorStatusTypeDegraded,
			Status: operatorv1.ConditionFalse,
			Reason: reason,
		})
}

func setProgressingTrue(operatorConfig *operatorv1.ServiceCA, reason, message string) {
	v1helpers.SetOperatorCondition(&operatorConfig.Status.Conditions, operatorv1.OperatorCondition{
		Type:    operatorv1.OperatorStatusTypeProgressing,
		Status:  operatorv1.ConditionTrue,
		Reason:  reason,
		Message: message,
	})
}

func setAvailableTrue(operatorConfig *operatorv1.ServiceCA, reason string) {
	v1helpers.SetOperatorCondition(&operatorConfig.Status.Conditions, operatorv1.OperatorCondition{
		Type:   operatorv1.OperatorStatusTypeAvailable,
		Status: operatorv1.ConditionTrue,
		Reason: reason,
	})
}

func setProgressingFalse(operatorConfig *operatorv1.ServiceCA, reason, message string) {
	v1helpers.SetOperatorCondition(&operatorConfig.Status.Conditions, operatorv1.OperatorCondition{
		Type:    operatorv1.OperatorStatusTypeProgressing,
		Status:  operatorv1.ConditionFalse,
		Reason:  reason,
		Message: message,
	})
}

func setAvailableFalse(operatorConfig *operatorv1.ServiceCA, reason, message string) {
	v1helpers.SetOperatorCondition(&operatorConfig.Status.Conditions, operatorv1.OperatorCondition{
		Type:    operatorv1.OperatorStatusTypeAvailable,
		Status:  operatorv1.ConditionFalse,
		Reason:  reason,
		Message: message,
	})
}

func setUpgradeableTrue(operatorConfig *operatorv1.ServiceCA, reason string) {
	v1helpers.SetOperatorCondition(&operatorConfig.Status.Conditions, operatorv1.OperatorCondition{
		Type:   operatorv1.OperatorStatusTypeUpgradeable,
		Status: operatorv1.ConditionTrue,
		Reason: reason,
	})
}

func isDeploymentStatusAvailable(deploy appsv1.Deployment) bool {
	return deploy.Status.AvailableReplicas > 0
}

// Return true if no replica instances remaining from the previous deployment.
// There may still be additional replica instances being created.
func isDeploymentStatusAvailableAndUpdated(deploy appsv1.Deployment) bool {
	return deploy.Status.AvailableReplicas > 0 &&
		deploy.Status.ObservedGeneration >= deploy.Generation &&
		deploy.Status.UpdatedReplicas == deploy.Status.Replicas
}

func isDeploymentStatusComplete(deploy appsv1.Deployment) bool {
	replicas := int32(1)
	if deploy.Spec.Replicas != nil {
		replicas = *(deploy.Spec.Replicas)
	}
	return deploy.Status.UpdatedReplicas == replicas &&
		deploy.Status.Replicas == replicas &&
		deploy.Status.AvailableReplicas == replicas &&
		deploy.Status.ObservedGeneration >= deploy.Generation
}

// syncStatus computes the operator conditions for this sync into
// operatorConfigCopy.
func (c *serviceCAOperator) syncStatus(operatorConfigCopy *operatorv1.ServiceCA, existingDeployments *appsv1.DeploymentList, targetDeploymentNames sets.String) {
	versionUpdatable := true
	versionUpdatableAndDeploymentsComplete := true
	statusMsg := ""
	// The operator version is seeded at startup from the ClusterOperator status
	// persisted by previous processes (OCPBUGS-86819); when it differs from the
	// version of this process, an operator upgrade is in flight and the status
	// has not caught up yet.
	storedOperatorVersion := c.versionGetter.GetVersions()["operator"]
	runningOperatorVersion := os.Getenv(operatorVersionEnvName)
	existingDeploymentNames := sets.String{}
	for _, dep := range existingDeployments.Items {
		existingDeploymentNames.Insert(dep.Name)
		// If there isn't at least one replica from each deployment, Available=False
		reason := "ManagedDeploymentsNotReady"
		if dep.DeletionTimestamp != nil {
			statusMsg += fmt.Sprintf("\n%s deleting", dep.Name)
			setProgressingTrue(operatorConfigCopy, reason, statusMsg)
			setAvailableFalse(operatorConfigCopy, reason, statusMsg)
			versionUpdatable = false
			versionUpdatableAndDeploymentsComplete = false
			continue
		}
		if !isDeploymentStatusAvailable(dep) {
			statusMsg += fmt.Sprintf("\n%s does not have available replicas", dep.Name)
			setProgressingTrue(operatorConfigCopy, reason, statusMsg)
			setAvailableFalse(operatorConfigCopy, reason, statusMsg)
			versionUpdatable = false
			versionUpdatableAndDeploymentsComplete = false
			continue
		}
		if !isDeploymentStatusAvailableAndUpdated(dep) {
			statusMsg += fmt.Sprintf("\n%s is updating", dep.Name)
			versionUpdatable = false
			versionUpdatableAndDeploymentsComplete = false
			continue
		} else if !isDeploymentStatusComplete(dep) {
			versionUpdatableAndDeploymentsComplete = false
			statusMsg += fmt.Sprintf("\n%s is creating replicas.", dep.Name)
			continue
		}
	}
	missing := targetDeploymentNames.Difference(existingDeploymentNames)
	if len(missing) > 0 {
		reason := "ManagedDeploymentsNotFound"
		statusMsg = fmt.Sprintf("Deployments %v not found", missing)
		setProgressingTrue(operatorConfigCopy, reason, statusMsg)
		setAvailableFalse(operatorConfigCopy, reason, statusMsg)
		return
	}

	// All deployments and their replicas are available and updated, no previous instances exist
	if versionUpdatableAndDeploymentsComplete {
		reason := "ManagedDeploymentsCompleteAndUpdated"
		setAvailableTrue(operatorConfigCopy, reason)
		if storedOperatorVersion != "" && storedOperatorVersion != runningOperatorVersion {
			// Upgrade in flight: the deployments already run the version of this
			// process, but the status still reports the version persisted by the
			// previous process. The upgrade spans three syncs:
			//
			//   sync N   hold Progressing=True (reason UpgradeInProgress,
			//            mirroring cluster-olm-operator#173) and leave the version
			//            getter alone; a failed status write retries the hold.
			//   sync N+1 the hold is confirmed published on the ClusterOperator
			//            beside the old version: land the running version in the
			//            getter. This sync changes only the getter, so Sync
			//            (operator.go) enqueues the final sync itself.
			//   sync N+2 stored matches running: report Progressing=False as
			//            before; the upgrade window has been observable.
			//
			// OCPBUGS-86819.
			setProgressingTrue(operatorConfigCopy, upgradeInProgressReason,
				fmt.Sprintf("Progressing towards operator version %s", runningOperatorVersion))
			if c.holdPersisted && c.upgradeHoldPublished(storedOperatorVersion) {
				c.setVersion()
			}
		} else {
			setProgressingFalse(operatorConfigCopy, reason, "All service-ca-operator deployments updated")
			c.setVersion()
		}
		return
	}
	// No instances of previous deployments,
	// some replicas are missing, but each has at least 1 available; set Progressing=true
	if versionUpdatable {
		reason := "ManagedDeploymentsAvailableAndUpdated"
		setAvailableTrue(operatorConfigCopy, reason)
		setProgressingTrue(operatorConfigCopy, reason, statusMsg)
		// This path advertises Progressing=True too, but publishing the new
		// version in the same sync would let a failed status write close the
		// upgrade window before anything observed it. Hold to the same rule as
		// the complete branch above. OCPBUGS-86819.
		if storedOperatorVersion == "" || storedOperatorVersion == runningOperatorVersion ||
			(c.holdPersisted && c.upgradeHoldPublished(storedOperatorVersion)) {
			c.setVersion()
		}
		return
	}
	// All deployments have at least 1 replica, but some are of previous versions
	// don't report new version, set Progressing=true
	reason := "ManagedDeploymentsAvailable"
	setAvailableTrue(operatorConfigCopy, reason)
	setProgressingTrue(operatorConfigCopy, reason, statusMsg)
}

func (c *serviceCAOperator) setVersion() {
	version := os.Getenv(operatorVersionEnvName)
	if c.versionGetter.GetVersions()["operator"] != version {
		// Set current version
		c.versionGetter.SetVersion("operator", version)
	}
}
