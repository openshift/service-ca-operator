package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	flareTestCurrentVersion  = "4.22.0-current"
	flareTestPreviousVersion = "4.21.0-previous"
)

// flareTestServer serves the API surfaces the upgrade progress flare reads and
// writes, recording every request so tests can assert what the command wiring
// actually sent.
type flareTestServer struct {
	server        *httptest.Server
	infraRequests int
	coRequests    int
	updates       []*configv1.ClusterOperator
	// infraStarted fires when the infrastructure read reaches the server.
	infraStarted chan struct{}
	// blockInfraReads makes the infrastructure read hang until the client
	// context is cancelled, modeling an in-flight pre-start API call.
	blockInfraReads bool
	mu              sync.Mutex
}

func newFlareTestServer(t *testing.T, topology configv1.TopologyMode) *flareTestServer {
	t.Helper()

	fake := &flareTestServer{infraStarted: make(chan struct{})}
	clusterOperator := &configv1.ClusterOperator{
		ObjectMeta: metav1.ObjectMeta{Name: "service-ca"},
		Status: configv1.ClusterOperatorStatus{
			Versions: []configv1.OperandVersion{{Name: "operator", Version: flareTestPreviousVersion}},
			Conditions: []configv1.ClusterOperatorStatusCondition{
				{Type: configv1.OperatorAvailable, Status: configv1.ConditionTrue, Reason: "AsExpected"},
				{Type: configv1.OperatorProgressing, Status: configv1.ConditionFalse, Reason: "ManagedDeploymentsCompleteAndUpdated"},
			},
		},
	}
	infrastructure := &configv1.Infrastructure{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster"},
		Status:     configv1.InfrastructureStatus{ControlPlaneTopology: topology},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/apis/config.openshift.io/v1/infrastructures/cluster", func(w http.ResponseWriter, r *http.Request) {
		fake.mu.Lock()
		fake.infraRequests++
		fake.mu.Unlock()
		fake.infraStartedOnce()
		if fake.blockInfraReads {
			<-r.Context().Done()
			return
		}
		writeFlareTestObject(t, w, infrastructure)
	})
	mux.HandleFunc("/apis/config.openshift.io/v1/clusteroperators/service-ca", func(w http.ResponseWriter, r *http.Request) {
		fake.mu.Lock()
		fake.coRequests++
		fake.mu.Unlock()
		writeFlareTestObject(t, w, clusterOperator)
	})
	mux.HandleFunc("/apis/config.openshift.io/v1/clusteroperators/service-ca/status", func(w http.ResponseWriter, r *http.Request) {
		updated := &configv1.ClusterOperator{}
		if err := json.NewDecoder(r.Body).Decode(updated); err != nil {
			t.Errorf("failed to decode the status update: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fake.mu.Lock()
		fake.updates = append(fake.updates, updated)
		fake.mu.Unlock()
		writeFlareTestObject(t, w, updated)
	})
	fake.server = httptest.NewServer(mux)
	t.Cleanup(fake.server.Close)

	return fake
}

// infraStartedOnce fires the infraStarted channel once.
func (f *flareTestServer) infraStartedOnce() {
	f.mu.Lock()
	defer f.mu.Unlock()
	select {
	case <-f.infraStarted:
	default:
		close(f.infraStarted)
	}
}

func writeFlareTestObject(t *testing.T, w http.ResponseWriter, object interface{}) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(object); err != nil {
		t.Errorf("failed to encode the response: %v", err)
	}
}

// writeFlareTestKubeconfig writes a minimal kubeconfig pointing at the given
// server and returns its path.
func writeFlareTestKubeconfig(t *testing.T, serverURL string) string {
	t.Helper()
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	content := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: test
  cluster:
    server: %s
contexts:
- name: test
  context:
    cluster: test
    user: test
current-context: test
users:
- name: test
  user: {}
`, serverURL)
	if err := os.WriteFile(kubeconfig, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write the kubeconfig: %v", err)
	}
	return kubeconfig
}

// newFlareTestCommand returns the operator command with its kubeconfig flag
// pointed at the given server and the operator version env set.
func newFlareTestCommand(t *testing.T, kubeconfig string) *cobra.Command {
	t.Helper()
	t.Setenv("OPERATOR_IMAGE_VERSION", flareTestCurrentVersion)
	cmd := NewOperator()
	if cmd.PersistentPreRunE == nil {
		t.Fatal("the operator command has no PersistentPreRunE to run the flare")
	}
	if err := cmd.Flags().Set("kubeconfig", kubeconfig); err != nil {
		t.Fatalf("failed to set the kubeconfig flag: %v", err)
	}
	return cmd
}

func TestNewOperatorPreRunEUpgradeFlare(t *testing.T) {
	testCases := []struct {
		name             string
		topology         configv1.TopologyMode
		expectInfraRead  bool
		expectCORead     bool
		expectStatusPush bool
	}{
		{
			name:             "single-node upgrade writes the flare through the command wiring",
			topology:         configv1.SingleReplicaTopologyMode,
			expectInfraRead:  true,
			expectCORead:     true,
			expectStatusPush: true,
		},
		{
			name:            "highly-available topology skips the flare",
			topology:        configv1.HighlyAvailableTopologyMode,
			expectInfraRead: true,
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			fake := newFlareTestServer(t, test.topology)
			cmd := newFlareTestCommand(t, writeFlareTestKubeconfig(t, fake.server.URL))

			if err := cmd.PersistentPreRunE(cmd, nil); err != nil {
				t.Fatalf("PersistentPreRunE returned an error: %v", err)
			}

			fake.mu.Lock()
			defer fake.mu.Unlock()
			if test.expectInfraRead && fake.infraRequests != 1 {
				t.Errorf("expected exactly one infrastructure read, got %d", fake.infraRequests)
			}
			if test.expectCORead && fake.coRequests != 1 {
				t.Errorf("expected exactly one clusteroperator read, got %d", fake.coRequests)
			}
			if !test.expectCORead && fake.coRequests != 0 {
				t.Errorf("expected no clusteroperator reads, got %d", fake.coRequests)
			}
			if !test.expectStatusPush {
				if len(fake.updates) != 0 {
					t.Fatalf("expected no status updates, got %d", len(fake.updates))
				}
				return
			}
			if len(fake.updates) != 1 {
				t.Fatalf("expected exactly one status update, got %d", len(fake.updates))
			}
			updated := fake.updates[0]
			progressing := findFlareTestCondition(updated.Status.Conditions, configv1.OperatorProgressing)
			if progressing == nil {
				t.Fatal("no Progressing condition was set")
			}
			if progressing.Status != configv1.ConditionTrue {
				t.Errorf("expected Progressing=True, got %s", progressing.Status)
			}
			if progressing.Reason != "UpgradeInProgress" {
				t.Errorf("expected Progressing reason UpgradeInProgress, got %q", progressing.Reason)
			}
			wantMessage := fmt.Sprintf("service-ca-operator is being updated to %s; status update pending new leader", flareTestCurrentVersion)
			if progressing.Message != wantMessage {
				t.Errorf("expected Progressing message %q, got %q", wantMessage, progressing.Message)
			}
			available := findFlareTestCondition(updated.Status.Conditions, configv1.OperatorAvailable)
			if available == nil || available.Status != configv1.ConditionTrue {
				t.Errorf("expected the Available condition to be left untouched, got %+v", available)
			}
			if len(updated.Status.Versions) != 1 || updated.Status.Versions[0].Version != flareTestPreviousVersion {
				t.Errorf("expected the stored versions to be left untouched, got %+v", updated.Status.Versions)
			}
		})
	}
}

// TestReportUpgradeProgressAbortsOnCancelledContext verifies that cancelling
// the pre-run context aborts an in-flight flare API call and reports the
// cancellation, so a terminating pod stops the pre-start write promptly.
func TestReportUpgradeProgressAbortsOnCancelledContext(t *testing.T) {
	fake := newFlareTestServer(t, configv1.SingleReplicaTopologyMode)
	fake.blockInfraReads = true
	cmd := newFlareTestCommand(t, writeFlareTestKubeconfig(t, fake.server.URL))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- reportUpgradeProgress(ctx, cmd)
	}()

	// Wait until the infrastructure read is in flight, then cancel it the way
	// a termination signal would.
	select {
	case <-fake.infraStarted:
	case <-time.After(30 * time.Second):
		t.Fatal("the flare never reached the API server")
	}
	cancel()

	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.updates) != 0 {
		t.Fatalf("expected no status updates after cancellation, got %d", len(fake.updates))
	}
}

func findFlareTestCondition(conditions []configv1.ClusterOperatorStatusCondition, conditionType configv1.ClusterStatusConditionType) *configv1.ClusterOperatorStatusCondition {
	for i := range conditions {
		if conditions[i].Type == conditionType {
			return &conditions[i]
		}
	}
	return nil
}
