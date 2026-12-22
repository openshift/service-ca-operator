package operator

import (
	"context"
	"errors"
	"testing"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	configv1client "github.com/openshift/client-go/config/clientset/versioned/typed/config/v1"
	"github.com/openshift/library-go/pkg/operator/status"
)

// fakeClusterOperatorClient serves a fixed ClusterOperator (or error) through
// the real typed getter interface used by the production code paths under test.
type fakeClusterOperatorClient struct {
	configv1client.ClusterOperatorInterface
	clusterOperator *configv1.ClusterOperator
	err             error
}

func (f *fakeClusterOperatorClient) Get(ctx context.Context, name string, opts metav1.GetOptions) (*configv1.ClusterOperator, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.clusterOperator.DeepCopy(), nil
}

func clusterOperatorWithVersions(versions ...configv1.OperandVersion) *configv1.ClusterOperator {
	return &configv1.ClusterOperator{
		ObjectMeta: metav1.ObjectMeta{Name: clusterOperatorName},
		Status:     configv1.ClusterOperatorStatus{Versions: versions},
	}
}

func TestSeedVersionGetter(t *testing.T) {
	notFoundErr := apierrors.NewNotFound(schema.GroupResource{Group: "config.openshift.io", Resource: "clusteroperators"}, clusterOperatorName)

	testCases := []struct {
		name             string
		clusterOperator  *configv1.ClusterOperator
		err              error
		expectedVersions map[string]string
		// expectedResolved reports whether the seed settled the question of
		// what the previous process persisted. Only an unresolved seed may be
		// retried later; a resolved empty getter is a genuine fresh install.
		expectedResolved bool
	}{
		{
			name:             "persisted operator version seeds the getter",
			clusterOperator:  clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: "4.21.0"}, configv1.OperandVersion{Name: "controller", Version: "4.21.0"}),
			expectedVersions: map[string]string{"operator": "4.21.0"},
			expectedResolved: true,
		},
		{
			name:             "missing cluster operator is a resolved fresh install",
			err:              notFoundErr,
			expectedVersions: map[string]string{},
			expectedResolved: true,
		},
		{
			name:             "no persisted versions is a resolved fresh install",
			clusterOperator:  clusterOperatorWithVersions(),
			expectedVersions: map[string]string{},
			expectedResolved: true,
		},
		{
			name:             "empty persisted operator version is a resolved fresh install",
			clusterOperator:  clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: ""}),
			expectedVersions: map[string]string{},
			expectedResolved: true,
		},
		{
			name:             "versions of other operands are ignored",
			clusterOperator:  clusterOperatorWithVersions(configv1.OperandVersion{Name: "controller", Version: "4.21.0"}),
			expectedVersions: map[string]string{},
			expectedResolved: true,
		},
		{
			name:             "read error leaves the seed unresolved rather than looking like an install",
			err:              errors.New("transient read failure"),
			expectedVersions: map[string]string{},
			expectedResolved: false,
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			versionGetter := status.NewVersionGetter()
			resolved := seedVersionGetter(context.Background(), seedReadTimeout, &fakeClusterOperatorClient{clusterOperator: test.clusterOperator, err: test.err}, versionGetter)

			if resolved != test.expectedResolved {
				t.Errorf("expected resolved=%v, got %v", test.expectedResolved, resolved)
			}
			versions := versionGetter.GetVersions()
			if len(versions) != len(test.expectedVersions) {
				t.Fatalf("expected versions %v, got %v", test.expectedVersions, versions)
			}
			for name, version := range test.expectedVersions {
				if versions[name] != version {
					t.Errorf("expected %q to be %q, got %q", name, version, versions[name])
				}
			}
		})
	}
}

// blockingClusterOperatorClient models an apiserver read that never returns:
// it waits for the request context to be done and reports that instead.
type blockingClusterOperatorClient struct {
	configv1client.ClusterOperatorInterface
}

func (f *blockingClusterOperatorClient) Get(ctx context.Context, name string, opts metav1.GetOptions) (*configv1.ClusterOperator, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestSeedVersionGetterDoesNotBlockStartup(t *testing.T) {
	versionGetter := status.NewVersionGetter()

	resolved := seedVersionGetter(context.Background(), 10*time.Millisecond, &blockingClusterOperatorClient{}, versionGetter)

	if versions := versionGetter.GetVersions(); len(versions) != 0 {
		t.Errorf("a stalled seed read must leave the getter empty, got %v", versions)
	}
	// A timed-out read must not be mistaken for a fresh install, or the
	// upgrade hold is disabled for the life of the process.
	if resolved {
		t.Error("a stalled seed read must leave the seed unresolved so reconciliation retries it")
	}
}
