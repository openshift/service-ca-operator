package operator

import (
	"context"

	"github.com/spf13/cobra"
	"k8s.io/klog/v2"
	"k8s.io/utils/clock"

	configv1client "github.com/openshift/client-go/config/clientset/versioned"
	"github.com/openshift/library-go/pkg/config/client"
	"github.com/openshift/library-go/pkg/controller/controllercmd"
	"github.com/openshift/library-go/pkg/operator/status"
	"github.com/openshift/service-ca-operator/pkg/operator"
	"github.com/openshift/service-ca-operator/pkg/version"
)

const componentName = "service-ca-operator"

func NewOperator() *cobra.Command {
	cmd := controllercmd.
		NewControllerCommandConfig(componentName, version.Get(), operator.RunOperator, clock.RealClock{}).
		NewCommand()
	cmd.Use = "operator"
	cmd.Short = "Start the Service CA Operator"

	// OCPBUGS-86819: on single-node upgrades the replacement operator pod can be
	// the only surviving replica for most of the leader-election dead zone, and
	// then nobody reports the upgrade on the ClusterOperator. Flag it before the
	// process starts campaigning for leadership; the flare is best-effort and
	// never blocks startup.
	cmd.PersistentPreRunE = func(precmd *cobra.Command, args []string) error {
		reportUpgradeProgress(precmd)
		return nil
	}

	return cmd
}

// reportUpgradeProgress builds a standard API client from the command
// kubeconfig, using the same resolution the operator itself uses once started,
// and runs the upgrade progress flare. Any failure is logged and swallowed:
// the operator must always be allowed to start.
func reportUpgradeProgress(cmd *cobra.Command) {
	kubeconfig, err := cmd.Flags().GetString("kubeconfig")
	if err != nil {
		klog.V(2).Infof("Upgrade progress flare skipped: unable to read the kubeconfig flag: %v", err)
		return
	}
	restConfig, err := client.GetKubeConfigOrInClusterConfig(kubeconfig, nil)
	if err != nil {
		klog.V(2).Infof("Upgrade progress flare skipped: unable to create an API client configuration: %v", err)
		return
	}
	configClient, err := configv1client.NewForConfig(restConfig)
	if err != nil {
		klog.V(2).Infof("Upgrade progress flare skipped: unable to create an API client: %v", err)
		return
	}
	err = operator.ReportUpgradeProgress(context.Background(),
		configClient.ConfigV1().ClusterOperators(),
		configClient.ConfigV1().Infrastructures(),
		status.VersionForOperatorFromEnv(),
		clock.RealClock{},
	)
	if err != nil {
		klog.Warningf("Unable to report upgrade progress on the %s ClusterOperator before acquiring leadership: %v", componentName, err)
	}
}
