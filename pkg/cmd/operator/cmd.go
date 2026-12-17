package operator

import (
	"context"
	"os"
	"os/signal"
	"syscall"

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
	// never blocks startup. The controller's own shutdown context does not exist
	// yet (library-go installs its signal handler only inside Run), so bind the
	// flare to the termination signals here: a SIGTERM during the pre-start
	// status write cancels it instead of letting the call run on, and a signal
	// that already arrived aborts startup rather than campaigning for a lease
	// with a pod the kubelet is about to remove.
	cmd.PersistentPreRunE = func(precmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return reportUpgradeProgress(ctx, precmd)
	}

	return cmd
}

// reportUpgradeProgress builds a standard API client from the command
// kubeconfig, using the same resolution the operator itself uses once started,
// and runs the upgrade progress flare. Any flare failure is logged and
// swallowed: the operator must always be allowed to start. It returns a
// non-nil error only when the context was cancelled, so a termination signal
// during the pre-start flare stops the command.
func reportUpgradeProgress(ctx context.Context, cmd *cobra.Command) error {
	kubeconfig, err := cmd.Flags().GetString("kubeconfig")
	if err != nil {
		klog.V(2).Infof("Upgrade progress flare skipped: unable to read the kubeconfig flag: %v", err)
		return ctx.Err()
	}
	restConfig, err := client.GetKubeConfigOrInClusterConfig(kubeconfig, nil)
	if err != nil {
		klog.V(2).Infof("Upgrade progress flare skipped: unable to create an API client configuration: %v", err)
		return ctx.Err()
	}
	configClient, err := configv1client.NewForConfig(restConfig)
	if err != nil {
		klog.V(2).Infof("Upgrade progress flare skipped: unable to create an API client: %v", err)
		return ctx.Err()
	}
	err = operator.ReportUpgradeProgress(ctx,
		configClient.ConfigV1().ClusterOperators(),
		configClient.ConfigV1().Infrastructures(),
		status.VersionForOperatorFromEnv(),
		clock.RealClock{},
	)
	if err != nil {
		klog.Warningf("Unable to report upgrade progress on the %s ClusterOperator before acquiring leadership: %v", componentName, err)
	}
	return ctx.Err()
}
