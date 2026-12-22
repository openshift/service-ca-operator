package operator

import (
	"context"
	"errors"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	appsclientv1 "k8s.io/client-go/kubernetes/typed/apps/v1"
	coreclientv1 "k8s.io/client-go/kubernetes/typed/core/v1"
	rbacclientv1 "k8s.io/client-go/kubernetes/typed/rbac/v1"

	operatorv1 "github.com/openshift/api/operator/v1"
	_ "github.com/openshift/api/operator/v1/zz_generated.crd-manifests"
	configv1informers "github.com/openshift/client-go/config/informers/externalversions"
	configv1listers "github.com/openshift/client-go/config/listers/config/v1"
	operatorv1listers "github.com/openshift/client-go/operator/listers/operator/v1"
	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/status"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
	"github.com/openshift/library-go/pkg/pki"

	"github.com/openshift/service-ca-operator/pkg/operator/operatorclient"
)

type serviceCAOperator struct {
	operatorClient        *operatorclient.OperatorClient
	operatorConfigLister  operatorv1listers.ServiceCALister
	infrastructureLister  configv1listers.InfrastructureLister
	clusterOperatorLister configv1listers.ClusterOperatorLister

	appsv1Client  appsclientv1.AppsV1Interface
	corev1Client  coreclientv1.CoreV1Interface
	rbacv1Client  rbacclientv1.RbacV1Interface
	versionGetter status.VersionGetter
	eventRecorder events.Recorder

	// versionSeedUnresolved records that the startup read of the persisted
	// operator version failed, so the empty version getter cannot yet be read
	// as a fresh install. resolveVersionSeed retries from the informer cache.
	versionSeedUnresolved bool

	// holdPersisted records that a previous sync reported Progressing=True for
	// the stored version and that its status write landed. The version is
	// advanced only once this process has persisted the hold itself, so the
	// upgrade window can never rest on a Progressing=True written by something
	// else. Mutated only from Sync, which the factory serializes.
	holdPersisted bool

	minimumTrustDuration       time.Duration
	signingCertificateLifetime time.Duration

	enabledFeatureGates map[string]bool
	pkiProvider         pki.ConfigProvider
}

func NewServiceCAOperator(
	operatorClient *operatorclient.OperatorClient,

	namespacedKubeInformers informers.SharedInformerFactory,
	configInformers configv1informers.SharedInformerFactory,
	appsv1Client appsclientv1.AppsV1Interface,
	corev1Client coreclientv1.CoreV1Interface,
	rbacv1Client rbacclientv1.RbacV1Interface,
	versionGetter status.VersionGetter,
	eventRecorder events.Recorder,
	minimumTrustDuration time.Duration,
	signingCertificateLifetime time.Duration,
	enabledFeatureGates map[string]bool,
	versionSeedUnresolved bool,
) factory.Controller {
	c := &serviceCAOperator{
		operatorClient:        operatorClient,
		operatorConfigLister:  operatorClient.Informers.Operator().V1().ServiceCAs().Lister(),
		infrastructureLister:  configInformers.Config().V1().Infrastructures().Lister(),
		clusterOperatorLister: configInformers.Config().V1().ClusterOperators().Lister(),

		appsv1Client:  appsv1Client,
		corev1Client:  corev1Client,
		rbacv1Client:  rbacv1Client,
		versionGetter: versionGetter,
		eventRecorder: eventRecorder,

		versionSeedUnresolved: versionSeedUnresolved,

		minimumTrustDuration:       minimumTrustDuration,
		signingCertificateLifetime: signingCertificateLifetime,
		enabledFeatureGates:        enabledFeatureGates,
	}

	syncInformers := []factory.Informer{
		namespacedKubeInformers.Core().V1().ConfigMaps().Informer(),
		namespacedKubeInformers.Core().V1().ServiceAccounts().Informer(),
		namespacedKubeInformers.Core().V1().Secrets().Informer(),
		namespacedKubeInformers.Apps().V1().Deployments().Informer(),
		operatorClient.Informers.Operator().V1().ServiceCAs().Informer(),
		configInformers.Config().V1().Infrastructures().Informer(),
		// The upgrade hold is released on what the ClusterOperator publishes,
		// so this sync has to wake when it changes. It also guarantees the
		// lister resolveVersionSeed falls back to has synced. OCPBUGS-86819.
		configInformers.Config().V1().ClusterOperators().Informer(),
	}
	if c.enabledFeatureGates["ConfigurablePKI"] {
		syncInformers = append(syncInformers, configInformers.Config().V1alpha1().PKIs().Informer())
		c.pkiProvider = pki.NewListerConfigProvider(configInformers.Config().V1alpha1().PKIs().Lister(), "cluster")
	}

	return factory.New().
		WithInformers(syncInformers...).
		WithNamespaceInformer(
			namespacedKubeInformers.Core().V1().Namespaces().Informer(), operatorclient.TargetNamespace,
		).WithSync(c.Sync).
		ToController("ServiceCAOperator", eventRecorder.WithComponentSuffix("service-ca-operator"))
}

func (c *serviceCAOperator) Sync(ctx context.Context, syncCtx factory.SyncContext) error {
	operatorConfig, err := c.operatorConfigLister.Get("cluster")
	if err != nil {
		return err
	}
	infrastructure, err := c.infrastructureLister.Get("cluster")
	if err != nil {
		return err
	}

	operatorConfigCopy := operatorConfig.DeepCopy()
	switch operatorConfigCopy.Spec.ManagementState {
	case operatorv1.Unmanaged, operatorv1.Removed, "Paused":
		// Totally disable the sync loop in these states until we bump deps and replace sscs.
		return nil
	case operatorv1.Managed:
		// This is to push out deployments but does not handle deployment generation like it used to. It may need tweaking.
		versionAdvanced := false
		holdSet := false
		err := c.syncControllers(ctx, operatorConfigCopy, infrastructure)
		if err != nil {
			setDegradedTrue(operatorConfigCopy, "OperatorSyncLoopError", err.Error())
		} else {
			setDegradedFalse(operatorConfigCopy, "OperatorSyncLoopComplete")
			existingDeployments, err := c.appsv1Client.Deployments(operatorclient.TargetNamespace).List(ctx, metav1.ListOptions{})
			if err != nil {
				return fmt.Errorf("error listing deployments in %s: %v", operatorclient.TargetNamespace, err)
			}
			// Retry a failed startup seed before anything reads the getter: an
			// empty getter would otherwise be taken for a fresh install and
			// skip the upgrade hold entirely. OCPBUGS-86819.
			c.resolveVersionSeed()
			versionBefore := c.versionGetter.GetVersions()["operator"]
			c.syncStatus(operatorConfigCopy, existingDeployments, targetDeploymentNames)
			versionAdvanced = c.versionGetter.GetVersions()["operator"] != versionBefore
			holdSet = heldForUpgrade(operatorConfigCopy, versionBefore)
		}
		setUpgradeableTrue(operatorConfigCopy, "AsExpected")
		statusErr := c.updateStatus(ctx, operatorConfigCopy)
		// Only a hold whose write landed counts. A failed write clears the
		// record so the next sync re-reports the hold rather than advancing
		// the version on a window that was never persisted. OCPBUGS-86819.
		c.holdPersisted = holdSet && statusErr == nil
		if versionAdvanced && statusErr == nil {
			// The confirming sync changes only the version getter: the ServiceCA
			// status it produces is unchanged, so no watch event would otherwise
			// trigger the sync that reports Progressing=False. OCPBUGS-86819.
			syncCtx.Queue().Add(factory.DefaultQueueKey)
		}
		return errors.Join(err, statusErr)
	}
	return nil
}

func (c serviceCAOperator) updateStatus(ctx context.Context, operatorConfig *operatorv1.ServiceCA) error {
	_, _, err := v1helpers.UpdateStatus(ctx, c.operatorClient, func(status *operatorv1.OperatorStatus) error {
		operatorConfig.Status.OperatorStatus.DeepCopyInto(status)
		return nil
	})
	return err
}
