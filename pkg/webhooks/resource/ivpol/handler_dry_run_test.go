package ivpol

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	policiesv1beta1 "github.com/kyverno/api/api/policies.kyverno.io/v1beta1"
	celengine "github.com/kyverno/kyverno/pkg/cel/engine"
	"github.com/kyverno/kyverno/pkg/cel/libs"
	"github.com/kyverno/kyverno/pkg/cel/libs/imageverify"
	"github.com/kyverno/kyverno/pkg/cel/matching"
	ivpolengine "github.com/kyverno/kyverno/pkg/cel/policies/ivpol/engine"
	"github.com/kyverno/kyverno/pkg/config"
	imageverifycache "github.com/kyverno/kyverno/pkg/image/verification/cache"
	"github.com/kyverno/kyverno/pkg/image/verification/evaluator"
	"github.com/kyverno/kyverno/pkg/webhooks/handlers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/kyverno/sdk/extensions/imagedataloader"
	"gomodules.xyz/jsonpatch/v2"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"
)

// errMutateDigest is returned by failingMutateDigestPolicy.MutateDigest to
// simulate a digest-resolution failure without any network call.
var errMutateDigest = errors.New("injected digest resolution failure")

// failingMutateDigestCompiler compiles every policy into a failingMutateDigestPolicy.
type failingMutateDigestCompiler struct{}

func (failingMutateDigestCompiler) Compile(
	_ policiesv1beta1.ImageValidatingPolicyLike,
	_ []*policiesv1beta1.PolicyException,
) (evaluator.CompiledPolicy, field.ErrorList) {
	return failingMutateDigestPolicy{}, nil
}

// failingMutateDigestPolicy is a CompiledPolicy stub whose MutateDigest always
// returns errMutateDigest. Evaluate always passes so the validate path is silent.
type failingMutateDigestPolicy struct{}

func (failingMutateDigestPolicy) Evaluate(
	_ context.Context, _ imagedataloader.ImageContext, _ imageverifycache.Client,
	_ *imageverify.ImageVerificationResults, _ admission.Attributes, _ interface{},
	_ runtime.Object, _ bool, _ func() (map[string]any, error), _ libs.Context,
) (*evaluator.EvaluationResult, error) {
	return &evaluator.EvaluationResult{Result: true}, nil
}

func (failingMutateDigestPolicy) EnforceRequired(_ []string, _ *imageverify.ImageVerificationResults) error {
	return nil
}

func (failingMutateDigestPolicy) Tracing() bool { return false }

func (failingMutateDigestPolicy) MutateDigest(
	_ context.Context, _ imagedataloader.ImageContext, _ imageverifycache.Client,
	_ *imageverify.ImageVerificationResults, _ admission.Attributes, _ interface{},
	_ runtime.Object, _ unstructured.Unstructured, _ func() (map[string]any, error),
	_ config.Configuration, _ libs.Context,
) ([]jsonpatch.JsonPatchOperation, error) {
	return nil, errMutateDigest
}

// mutateFailHandler returns a handler with one Deny policy whose MutateDigest
// always fails, and the event recorder it writes to.
func mutateFailHandler(t *testing.T) (*handler, *recordedEvents) {
	t.Helper()
	const policyYAML = `
- metadata:
    name: pin-digests
  spec:
    validationActions: [Deny]
    matchConstraints:
      resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
    matchImageReferences:
    - glob: "registry.example.com/*"
    validationConfigurations:
      verifyDigest: false
      required: false
    validations:
    - expression: "true"
`
	var policies []*policiesv1beta1.ImageValidatingPolicy
	require.NoError(t, yaml.Unmarshal([]byte(policyYAML), &policies))
	likes := make([]policiesv1beta1.ImageValidatingPolicyLike, 0, len(policies))
	for _, p := range policies {
		likes = append(likes, p)
	}
	provider, err := ivpolengine.NewProvider(failingMutateDigestCompiler{}, likes, nil, celengine.ExceptionScopeAll)
	require.NoError(t, err)
	nsResolver := func(string) *corev1.Namespace { return nil }
	engine := ivpolengine.NewEngine(provider, nsResolver, matching.NewMatcher(), nil, nil, config.NewDefaultConfiguration(false))
	events := &recordedEvents{}
	return New(engine, libs.NewFakeContextProvider(), nil, false, events), events
}

// exampleRegistryPodRequest builds a CREATE Pod request whose container image
// matches registry.example.com/* so the policy above applies to it.
func exampleRegistryPodRequest(dryRun bool) *admissionv1.AdmissionRequest {
	return &admissionv1.AdmissionRequest{
		UID:       types.UID("dry-run-mutate-test"),
		Operation: admissionv1.Create,
		Kind:      metav1.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"},
		Resource:  metav1.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"},
		Namespace: "default",
		Name:      "web",
		DryRun:    ptr.To(dryRun),
		Object: runtime.RawExtension{Raw: []byte(`{
			"apiVersion": "v1",
			"kind": "Pod",
			"metadata": {"name": "web", "namespace": "default", "uid": "pod-uid"},
			"spec": {"containers": [{"name": "web", "image": "registry.example.com/nginx:1.27"}]}
		}`)},
	}
}

// TestAudit_DryRunEmitsNoEvents: a server-side dry run on the validate path must not
// record PolicyViolation events. The webhook declares sideEffects: NoneOnDryRun, and
// the request changes nothing. A real request still records them, and a dry run still
// returns the decision the real request would get.
func TestAudit_DryRunEmitsNoEvents(t *testing.T) {
	tests := []struct {
		name        string
		dryRun      bool
		wantAllowed bool
		wantEvents  bool
	}{{
		name:        "audit dry-run records nothing",
		dryRun:      true,
		wantAllowed: true,
	}, {
		name:        "audit records a violation",
		wantAllowed: true,
		wantEvents:  true,
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, events := traceTestHandler(t, false)
			req := tracePodRequest("web", `{}`)
			if tt.dryRun {
				req.DryRun = ptr.To(true)
			}
			resp := h.ValidateClustered(context.Background(), logr.Discard(), req, "", time.Now())
			assert.Equal(t, tt.wantAllowed, resp.Allowed)

			got := events.all()
			if !tt.wantEvents {
				assert.Empty(t, got)
			} else {
				assert.NotEmpty(t, got)
			}
		})
	}
}

// TestMutate_DryRunEmitsNoEvents: a server-side dry run on the mutate path must not
// emit events. The admission decision (allowed/denied) must be identical to the real
// request's decision.
//
// The handler under test uses a policy whose MutateDigest always returns an error
// (simulating an unreachable registry). That error is recorded as a RuleError result
// on the policy response, which mutationEvents would turn into a Kubernetes Event on
// a real request. On a dry run the guard must suppress that call entirely.
func TestMutate_DryRunEmitsNoEvents(t *testing.T) {
	tests := []struct {
		name       string
		dryRun     bool
		wantEvents bool
	}{{
		name:       "dry-run: same decision, no events",
		dryRun:     true,
		wantEvents: false,
	}, {
		name:       "real request: decision plus events",
		dryRun:     false,
		wantEvents: true,
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, events := mutateFailHandler(t)
			req := exampleRegistryPodRequest(tt.dryRun)

			// Build the admission request for the handler.
			admReq := handlers.AdmissionRequest{AdmissionRequest: *req}
			resp := h.MutateClustered(context.Background(), logr.Discard(), admReq, "", time.Now())

			// The policy has Deny action and MutateDigest fails, so the request is denied.
			assert.False(t, resp.Allowed, "a digest-pinning failure with Deny action must deny the request")

			got := events.all()
			if !tt.wantEvents {
				assert.Empty(t, got, "dry-run must not emit events")
			} else {
				assert.NotEmpty(t, got, "real request must emit events for the policy failure")
			}
		})
	}
}

// TestMutate_DryRunMatchesRealDecision: the admission response returned for a
// dry-run request must be identical to the one a real request would receive.
func TestMutate_DryRunMatchesRealDecision(t *testing.T) {
	hReal, _ := mutateFailHandler(t)
	hDry, _ := mutateFailHandler(t)

	real := hReal.MutateClustered(context.Background(), logr.Discard(),
		handlers.AdmissionRequest{AdmissionRequest: *exampleRegistryPodRequest(false)}, "", time.Now())
	dry := hDry.MutateClustered(context.Background(), logr.Discard(),
		handlers.AdmissionRequest{AdmissionRequest: *exampleRegistryPodRequest(true)}, "", time.Now())

	assert.Equal(t, real.Allowed, dry.Allowed, "dry-run and real request must produce the same admission decision")
	assert.Equal(t, real.Result, dry.Result, "dry-run and real request must produce the same result message")
}
