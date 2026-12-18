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
	}{
		{
			name:             "persisted operator version seeds the getter",
			clusterOperator:  clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: "4.21.0"}, configv1.OperandVersion{Name: "controller", Version: "4.21.0"}),
			expectedVersions: map[string]string{"operator": "4.21.0"},
		},
		{
			name:             "missing cluster operator leaves the getter empty",
			err:              notFoundErr,
			expectedVersions: map[string]string{},
		},
		{
			name:             "no persisted versions leaves the getter empty",
			clusterOperator:  clusterOperatorWithVersions(),
			expectedVersions: map[string]string{},
		},
		{
			name:             "empty persisted operator version leaves the getter empty",
			clusterOperator:  clusterOperatorWithVersions(configv1.OperandVersion{Name: "operator", Version: ""}),
			expectedVersions: map[string]string{},
		},
		{
			name:             "versions of other operands are ignored",
			clusterOperator:  clusterOperatorWithVersions(configv1.OperandVersion{Name: "controller", Version: "4.21.0"}),
			expectedVersions: map[string]string{},
		},
		{
			name:             "read error leaves the getter empty",
			err:              errors.New("transient read failure"),
			expectedVersions: map[string]string{},
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			versionGetter := status.NewVersionGetter()
			seedVersionGetter(context.Background(), seedReadTimeout, &fakeClusterOperatorClient{clusterOperator: test.clusterOperator, err: test.err}, versionGetter)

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

	seedVersionGetter(context.Background(), 10*time.Millisecond, &blockingClusterOperatorClient{}, versionGetter)

	if versions := versionGetter.GetVersions(); len(versions) != 0 {
		t.Errorf("a stalled seed read must leave the getter empty, got %v", versions)
	}
}
