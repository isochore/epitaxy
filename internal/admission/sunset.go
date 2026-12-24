// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/utils/clock"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/isochore/valence/api/registry"
	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
)

var bypassCounter, _ = otel.Meter("valence-operator").Int64Counter("valence.admission.emergency_bypass",
	metric.WithDescription("Uses of the break-glass annotation valence.isochore.github.io/emergency-bypass."))

// use is one algorithm that an object names or that a workload was observed with.
type use struct {
	what      string // the field or the observation, for messages
	class     string // CryptoSunsetRule algorithmClasses value
	sizeBits  int    // 0 when the algorithm has no key size
	codepoint int32  // TLS NamedGroup, or -1
}

func groupUse(what string, g registry.NamedGroup) use {
	u := use{what: what + " " + g.Name, class: g.SunsetClass, codepoint: int32(g.Codepoint)}
	if g.Class == registry.Classical && len(g.Constituents) == 1 {
		if a, ok := registry.AlgorithmByID(g.Constituents[0]); ok {
			u.sizeBits = a.KeySizeBits
		}
	}
	return u
}

func algorithmUse(what string, a registry.Algorithm) use {
	return use{what: what + " " + a.Name, class: a.SunsetClass, sizeBits: a.KeySizeBits, codepoint: -1}
}

// matches reports whether rule entry m matches u.
func matches(m v1alpha1.SunsetMatch, u use) bool {
	if u.codepoint >= 0 && slices.Contains(m.GroupCodepoints, u.codepoint) {
		return true
	}
	if !slices.Contains(m.AlgorithmClasses, u.class) {
		return false
	}
	return m.MaxKeySizeBits == nil || (u.sizeBits > 0 && int32(u.sizeBits) <= *m.MaxKeySizeBits)
}

// ruleHits returns the uses that rule r matches.
func ruleHits(r *v1alpha1.CryptoSunsetRule, uses []use) []use {
	var out []use
	for _, u := range uses {
		if slices.ContainsFunc(r.Spec.Match, func(m v1alpha1.SunsetMatch) bool { return matches(m, u) }) {
			out = append(out, u)
		}
	}
	return out
}

// Effective reports whether a rule applies now: confirmed, and at or after notAfter when it has one.
func Effective(r *v1alpha1.CryptoSunsetRule, now time.Time) bool {
	return r.Spec.Confirmed && (r.Spec.NotAfter == nil || !now.Before(r.Spec.NotAfter.Time))
}

// namedUses returns the algorithms that the spec of an object names.
// ok is false for the workload kinds, which name no algorithm.
func namedUses(obj *unstructured.Unstructured) (uses []use, ok bool) {
	switch obj.GroupVersionKind().GroupKind().String() {
	case "Certificate.cert-manager.io":
		alg, _, _ := unstructured.NestedString(obj.Object, "spec", "privateKey", "algorithm")
		size, _, _ := unstructured.NestedInt64(obj.Object, "spec", "privateKey", "size")
		if u, ok := certificateKey(alg, int(size)); ok {
			uses = append(uses, u)
		}
		return uses, true
	case "ClientTrafficPolicy.gateway.envoyproxy.io", "Backend.gateway.envoyproxy.io":
		return curveUses(obj, "spec", "tls", "ecdhCurves"), true
	case "EnvoyProxy.gateway.envoyproxy.io":
		return curveUses(obj, "spec", "backendTLS", "ecdhCurves"), true
	case "CryptoMigrationPolicy.valence.isochore.github.io":
		groups, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "targetProfile", "preferredTlsGroups")
		for _, name := range groups {
			if g, ok := registry.GroupByName(name); ok {
				uses = append(uses, groupUse("preferredTlsGroups", g))
			}
		}
		alg, _, _ := unstructured.NestedString(obj.Object, "spec", "targetProfile", "targetSignatureAlgorithm")
		if a, ok := registry.AlgorithmByName(alg); ok {
			uses = append(uses, algorithmUse("targetSignatureAlgorithm", a))
		}
		return uses, true
	}
	return nil, false
}

func curveUses(obj *unstructured.Unstructured, fields ...string) []use {
	curves, _, _ := unstructured.NestedStringSlice(obj.Object, fields...)
	var out []use
	for _, c := range curves {
		if g, ok := registry.GroupByEnvoyName(c); ok {
			out = append(out, groupUse("ecdhCurves", g))
		}
	}
	return out
}

// certificateKey maps a cert-manager privateKey to its registry algorithm. The
// defaults are those of cert-manager v1.22: RSA, 2048 bits for RSA, 384 bits
// for ECDSA and ML-DSA-44.
func certificateKey(alg string, size int) (use, bool) {
	const what = "privateKey"
	switch alg {
	case "", "RSA":
		if size == 0 {
			size = 2048
		}
		if a, ok := registry.AlgorithmByName("RSA-" + strconv.Itoa(size)); ok {
			return algorithmUse(what, a), true
		}
		// A size that the registry does not list keeps the class of the RSA family.
		a, _ := registry.AlgorithmByName("RSA-2048")
		return use{what: fmt.Sprintf("%s RSA-%d", what, size), class: a.SunsetClass, sizeBits: size, codepoint: -1}, true
	case "ECDSA":
		if size == 0 {
			size = 384
		}
		a, ok := registry.AlgorithmByName("ECDSA-P" + strconv.Itoa(size))
		return algorithmUse(what, a), ok
	case "Ed25519":
		a, ok := registry.AlgorithmByName("Ed25519")
		return algorithmUse(what, a), ok
	case "MLDSA":
		if size == 0 {
			size = 44
		}
		a, ok := registry.AlgorithmByName("ML-DSA-" + strconv.Itoa(size))
		return algorithmUse(what, a), ok
	}
	return use{}, false
}

// postureUses returns the algorithms that the engine observed on a workload.
// The summary names the group codepoints of the blocking legacy callers and
// only a flag for the draft codepoints, so both draft codepoints count.
func postureUses(wcs *v1alpha1.WorkloadCryptoSummary) []use {
	var out []use
	for _, c := range wcs.Status.TopBlockingLegacyCallers {
		if g, ok := registry.GroupByCodepoint(uint16(c.NamedGroup)); ok {
			out = append(out, groupUse("observed group", g))
		}
	}
	if wcs.Status.ObsoleteDraftGroupsObserved {
		for _, g := range registry.Groups() {
			if g.Class == registry.ObsoleteDraft {
				out = append(out, groupUse("observed group", g))
			}
		}
	}
	return out
}

// Rules returns the effective rules for a namespace.
func Rules(ctx context.Context, r client.Reader, namespace string, now time.Time) ([]v1alpha1.CryptoSunsetRule, error) {
	var list v1alpha1.CryptoSunsetRuleList
	if err := r.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list CryptoSunsetRules: %w", err)
	}
	var ns *corev1.Namespace
	var out []v1alpha1.CryptoSunsetRule
	for _, rule := range list.Items {
		if !Effective(&rule, now) {
			continue
		}
		if rule.Spec.NamespaceSelector != nil {
			if ns == nil {
				ns = &corev1.Namespace{}
				if err := r.Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
					return nil, fmt.Errorf("get namespace %s: %w", namespace, err)
				}
			}
			sel, err := metav1.LabelSelectorAsSelector(rule.Spec.NamespaceSelector)
			if err != nil || !sel.Matches(labels.Set(ns.Labels)) {
				continue
			}
		}
		out = append(out, rule)
	}
	return out, nil
}

// Sunset is the validating webhook sunset.valence.isochore.github.io.
type Sunset struct {
	Reader    client.Reader
	Protected []string
	Clock     clock.Clock
}

func (h *Sunset) Handle(ctx context.Context, req admission.Request) admission.Response {
	if slices.Contains(h.Protected, req.Namespace) {
		return admission.Allowed("protected namespace")
	}
	obj, err := decode(req.Object.Raw)
	if err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	// A deletion must finish, so an object that is going away is never denied.
	if obj.GetDeletionTimestamp() != nil {
		return admission.Allowed("")
	}
	rules, err := Rules(ctx, h.Reader, req.Namespace, h.Clock.Now())
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}
	if len(rules) == 0 {
		return admission.Allowed("")
	}
	uses, named := namedUses(obj)
	if !named {
		return admission.Allowed("").WithWarnings(h.workloadWarnings(ctx, req, rules)...)
	}
	var old []use
	if len(req.OldObject.Raw) > 0 {
		if o, err := decode(req.OldObject.Raw); err == nil {
			old, _ = namedUses(o)
		}
	}
	var warnings []string
	for i := range rules {
		r := &rules[i]
		for _, u := range ruleHits(r, uses) {
			msg := fmt.Sprintf("CryptoSunsetRule %s (%s): %s is sunset", r.Name, r.Spec.Source, u.what)
			// Only a new use is denied. An update that keeps an old use, such as a
			// finalizer removal, must pass, or it would block the fix.
			if r.Spec.Action == "Deny" && !slices.Contains(old, u) {
				return admission.Denied(msg)
			}
			warnings = append(warnings, msg)
		}
	}
	return admission.Allowed("").WithWarnings(warnings...)
}

// workloadWarnings warns from the observed posture of the workload; a denial would also block the fix.
func (h *Sunset) workloadWarnings(ctx context.Context, req admission.Request, rules []v1alpha1.CryptoSunsetRule) []string {
	var wcs v1alpha1.WorkloadCryptoSummary
	key := client.ObjectKey{Namespace: req.Namespace, Name: strings.ToLower(req.Kind.Kind) + "-" + req.Name}
	if req.Name == "" || h.Reader.Get(ctx, key, &wcs) != nil {
		return nil
	}
	var out []string
	uses := postureUses(&wcs)
	for i := range rules {
		for _, u := range ruleHits(&rules[i], uses) {
			out = append(out, fmt.Sprintf("CryptoSunsetRule %s (%s): the workload uses %s", rules[i].Name, rules[i].Spec.Source, u.what))
		}
	}
	return out
}

func decode(raw []byte) (*unstructured.Unstructured, error) {
	u := &unstructured.Unstructured{}
	if err := json.Unmarshal(raw, &u.Object); err != nil {
		return nil, fmt.Errorf("decode object: %w", err)
	}
	return u, nil
}

// Bypass is the webhook bypass.valence.isochore.github.io. It matches only objects with the
// break-glass annotation, always allows them and counts the use.
type Bypass struct{}

func (Bypass) Handle(ctx context.Context, req admission.Request) admission.Response {
	if req.DryRun == nil || !*req.DryRun {
		bypassCounter.Add(ctx, 1, metric.WithAttributes(attribute.String("namespace", req.Namespace), attribute.String("resource", req.Resource.Resource)))
	}
	return admission.Allowed("break-glass annotation " + AnnotationBypass)
}
