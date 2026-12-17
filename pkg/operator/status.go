package operator

import (
	"fmt"
	"os"

	appsv1 "k8s.io/api/apps/v1"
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

// hasPersistedUpgradeInProgress reports whether the operator config, as last
// persisted by a previous sync, carries the upgrade-hold Progressing=True
// condition. syncStatus advances the version getter only after this
// confirmation so a failed status write retries the hold instead of silently
// stamping the new version and never advertising the upgrade window
// (OCPBUGS-86819).
func hasPersistedUpgradeInProgress(operatorConfig *operatorv1.ServiceCA) bool {
	condition := v1helpers.FindOperatorCondition(operatorConfig.Status.Conditions, operatorv1.OperatorStatusTypeProgressing)
	return condition != nil &&
		condition.Status == operatorv1.ConditionTrue &&
		condition.Reason == upgradeInProgressReason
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

// syncStatus computes the operator conditions for this sync. operatorConfig is
// the operator config as last persisted (and observed through the informer);
// operatorConfigCopy is the same object mutated with the conditions this sync
// produces.
func (c *serviceCAOperator) syncStatus(operatorConfig, operatorConfigCopy *operatorv1.ServiceCA, existingDeployments *appsv1.DeploymentList, targetDeploymentNames sets.String) {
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
			//   sync N+1 the hold is confirmed persisted in the operator config:
			//            land the running version in the getter. This sync
			//            changes only the getter, so Sync (operator.go) enqueues
			//            the final sync itself.
			//   sync N+2 stored matches running: report Progressing=False as
			//            before; the upgrade window has been observable.
			//
			// OCPBUGS-86819.
			setProgressingTrue(operatorConfigCopy, upgradeInProgressReason,
				fmt.Sprintf("Progressing towards operator version %s", runningOperatorVersion))
			if hasPersistedUpgradeInProgress(operatorConfig) {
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
		c.setVersion()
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
