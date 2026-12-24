// SPDX-License-Identifier: Apache-2.0

//go:build chart

// Package chart_test renders the Helm chart (make test-chart). It needs helm in PATH.
package chart_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/utils/ptr"
)

var configs = map[string][]string{
	"minimal":        {"--set=cbom.ociRepository=registry.example.com/valence"},
	"every option":   {"--values=testdata/every-option.yaml"},
	"inventory only": {"--set=inventoryOnly=true"},
}

func helm(args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	cmd := exec.Command("helm", append([]string{"template", "valence", "."}, args...)...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, stderr.String())
	}
	return out, nil
}

func render(t *testing.T, args ...string) []*unstructured.Unstructured {
	t.Helper()
	out, err := helm(append([]string{"--namespace=valence-system"}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	var objs []*unstructured.Unstructured
	dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(out), 4096)
	for {
		u := &unstructured.Unstructured{}
		if err := dec.Decode(&u.Object); errors.Is(err, io.EOF) {
			return objs
		} else if err != nil {
			t.Fatal(err)
		}
		if u.Object != nil {
			objs = append(objs, u)
		}
	}
}

func as[T any](t *testing.T, u *unstructured.Unstructured) *T {
	t.Helper()
	o := new(T)
	if err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(u.Object, o, true); err != nil {
		t.Fatalf("%s %s: %v", u.GetKind(), u.GetName(), err)
	}
	return o
}

func podTemplates(t *testing.T, objs []*unstructured.Unstructured) map[string]corev1.PodSpec {
	t.Helper()
	out := map[string]corev1.PodSpec{}
	for _, u := range objs {
		switch u.GetKind() {
		case "Deployment":
			out[u.GetName()] = as[appsv1.Deployment](t, u).Spec.Template.Spec
		case "DaemonSet":
			out[u.GetName()] = as[appsv1.DaemonSet](t, u).Spec.Template.Spec
		case "Job":
			out[u.GetName()] = as[batchv1.Job](t, u).Spec.Template.Spec
		}
	}
	return out
}

// TestPrivileges compares every privilege of every pod with testdata/privileges.txt, the
// privilege model of Valence. A new line there needs a security review.
func TestPrivileges(t *testing.T) {
	for name, tc := range map[string]struct {
		files []string
		args  []string
	}{
		"default":        {[]string{"privileges.txt", "privileges-operator-cluster.txt"}, configs["minimal"]},
		"namespaces":     {[]string{"privileges.txt", "privileges-operator-namespaces.txt"}, append(slices.Clone(configs["minimal"]), "--set=operator.namespaces={shop,billing}")},
		"inventory only": {[]string{"privileges-inventory-only.txt"}, configs["inventory only"]},
		"deep discovery": {[]string{"privileges.txt", "privileges-operator-cluster.txt", "privileges-deep-discovery.txt"}, append(slices.Clone(configs["minimal"]), "--set=deepDiscovery.enabled=true")},
	} {
		t.Run(name, func(t *testing.T) {
			var want []string
			for _, f := range tc.files {
				b, err := os.ReadFile("testdata/" + f)
				if err != nil {
					t.Fatal(err)
				}
				for line := range strings.Lines(string(b)) {
					if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
						want = append(want, strings.Join(strings.Fields(line), " "))
					}
				}
			}
			slices.Sort(want)
			objs := render(t, tc.args...)
			var got []string
			for name, spec := range podTemplates(t, objs) {
				for _, l := range append(podPrivileges(spec), rbac(t, objs, spec.ServiceAccountName)...) {
					got = append(got, name+" "+l)
				}
			}
			slices.Sort(got)
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("the chart does not have the documented privileges (-documented +chart):\n%s", diff)
			}
		})
	}
}

// With operator.namespaces, the operator gets the same list, and sees only the pods of these namespaces.
// The sunset rules still apply in the whole cluster.
func TestOperatorNamespaces(t *testing.T) {
	objs := render(t, append(slices.Clone(configs["minimal"]), "--set=operator.namespaces={shop,billing}")...)
	if args := podTemplates(t, objs)["valence-operator"].Containers[0].Args; !slices.Contains(args, "--namespaces=shop,billing") {
		t.Errorf("the operator does not get the list: %v", args)
	}
	for _, u := range objs {
		var selector *metav1.LabelSelector
		var condition string
		op, want := metav1.LabelSelectorOpNotIn, "!(request.namespace in ['kube-system', "
		switch u.GetKind() {
		case "MutatingWebhookConfiguration":
			w := as[admissionregistrationv1.MutatingWebhookConfiguration](t, u).Webhooks[0]
			selector, condition = w.NamespaceSelector, w.MatchConditions[0].Expression
			op, want = metav1.LabelSelectorOpIn, "request.namespace in ['shop', 'billing']"
			if !slices.Equal(selector.MatchExpressions[0].Values, []string{"shop", "billing"}) {
				t.Errorf("the pod webhook selects %v", selector)
			}
		case "ValidatingWebhookConfiguration":
			w := as[admissionregistrationv1.ValidatingWebhookConfiguration](t, u).Webhooks[0]
			selector, condition = w.NamespaceSelector, w.MatchConditions[0].Expression
		default:
			continue
		}
		if selector.MatchExpressions[0].Operator != op || !strings.HasPrefix(condition, want) {
			t.Errorf("%s: selector %v and condition %s, want %s and %s", u.GetName(), selector, condition, op, want)
		}
	}
}

func TestExternalIssuers(t *testing.T) {
	const line = "rbac cluster get clusterissuers.issuers.example.com"
	for name, want := range map[string]bool{"minimal": false, "every option": true} {
		if got := slices.Contains(rbac(t, render(t, configs[name]...), "valence-operator"), line); got != want {
			t.Errorf("%s: %q is %t, want %t", name, line, got, want)
		}
	}
}

// Every component that selects the pods of a policy must use the same namespace.
func TestEnvoyGatewayNamespace(t *testing.T) {
	for name, want := range map[string]string{"minimal": "envoy-gateway-system", "every option": "gateways"} {
		var got []string
		for pod, s := range podTemplates(t, render(t, configs[name]...)) {
			if slices.Contains(s.Containers[0].Args, "--envoy-gateway-namespace="+want) {
				got = append(got, pod)
			}
		}
		slices.Sort(got)
		pods := []string{"valence-cbom-engine", "valence-operator", "valence-probe"}
		if name == "every option" {
			pods = append(pods, "valence-probe-deep")
		}
		if !slices.Equal(got, pods) {
			t.Errorf("%s: %v have the namespace %s, want %v", name, got, want, pods)
		}
	}
}

func podPrivileges(s corev1.PodSpec) []string {
	var out []string
	add := func(on bool, format string, a ...any) {
		if on {
			out = append(out, fmt.Sprintf(format, a...))
		}
	}
	add(s.HostPID, "hostPID")
	add(s.HostIPC, "hostIPC")
	add(s.HostNetwork, "hostNetwork")
	host := map[string]string{}
	for _, v := range s.Volumes {
		switch {
		case v.HostPath != nil:
			host[v.Name] = "hostPath " + v.HostPath.Path
		case v.Secret != nil:
			keys := ""
			for _, i := range v.Secret.Items {
				keys += "[" + i.Key + "]"
			}
			host[v.Name] = "secret " + v.Secret.SecretName + keys
		case v.ConfigMap != nil:
			host[v.Name] = "configMap " + v.ConfigMap.Name
		}
	}
	for _, c := range append(slices.Clone(s.InitContainers), s.Containers...) {
		sc := c.SecurityContext
		if sc == nil {
			sc = &corev1.SecurityContext{}
		}
		if !restricted(s.SecurityContext, sc) {
			add(true, "%s not-restricted", c.Name)
		}
		add(sc.Privileged != nil && *sc.Privileged, "%s privileged", c.Name)
		add(sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem, "%s writable-root-filesystem", c.Name)
		if sc.Capabilities != nil {
			for _, cp := range sc.Capabilities.Add {
				add(true, "%s CAP_%s", c.Name, cp)
			}
		}
		if p := sc.SeccompProfile; p != nil {
			add(true, "%s seccomp %s", c.Name, ptr.Deref(p.LocalhostProfile, string(p.Type)))
		}
		if p := sc.AppArmorProfile; p != nil {
			add(true, "%s apparmor %s", c.Name, p.Type)
		}
		if o := sc.SELinuxOptions; o != nil {
			add(true, "%s selinux %s", c.Name, o.Type)
		}
		for _, m := range c.VolumeMounts {
			if h := host[m.Name]; h != "" {
				mode := "rw"
				if m.ReadOnly {
					mode = "ro"
				}
				if m.MountPropagation != nil {
					mode += " " + string(*m.MountPropagation)
				}
				add(true, "%s %s %s", c.Name, h, mode)
			}
		}
	}
	return out
}

// restricted reports whether the container meets the restricted pod security standard.
func restricted(pod *corev1.PodSecurityContext, c *corev1.SecurityContext) bool {
	if pod == nil {
		pod = &corev1.PodSecurityContext{}
	}
	seccomp := c.SeccompProfile
	if seccomp == nil {
		seccomp = pod.SeccompProfile
	}
	nonRoot := c.RunAsNonRoot
	if nonRoot == nil {
		nonRoot = pod.RunAsNonRoot
	}
	return nonRoot != nil && *nonRoot && seccomp != nil && seccomp.Type != corev1.SeccompProfileTypeUnconfined &&
		c.AllowPrivilegeEscalation != nil && !*c.AllowPrivilegeEscalation &&
		c.Capabilities != nil && slices.Equal(c.Capabilities.Drop, []corev1.Capability{"ALL"}) && len(c.Capabilities.Add) == 0 &&
		(c.Privileged == nil || !*c.Privileged)
}

func rbac(t *testing.T, objs []*unstructured.Unstructured, sa string) []string {
	t.Helper()
	rules := map[string][]rbacv1.PolicyRule{}
	for _, u := range objs {
		if k := u.GetKind(); k == "ClusterRole" || k == "Role" {
			rules[k+"/"+u.GetName()] = as[rbacv1.ClusterRole](t, func() *unstructured.Unstructured {
				c := u.DeepCopy()
				c.SetKind("ClusterRole")
				return c
			}()).Rules
		}
	}
	var out []string
	for _, u := range objs {
		if k := u.GetKind(); k != "ClusterRoleBinding" && k != "RoleBinding" {
			continue
		}
		b := as[rbacv1.ClusterRoleBinding](t, u)
		if !slices.ContainsFunc(b.Subjects, func(s rbacv1.Subject) bool { return s.Kind == "ServiceAccount" && s.Name == sa }) {
			continue
		}
		scope := "cluster"
		if u.GetNamespace() != "" {
			scope = u.GetNamespace()
		}
		rs, ok := rules[b.RoleRef.Kind+"/"+b.RoleRef.Name]
		if !ok {
			out = append(out, "rbac "+scope+" role "+b.RoleRef.Name)
			continue
		}
		// One line per resource, however the rules group them.
		verbs := map[string]map[string]bool{}
		for _, r := range rs {
			names := r.ResourceNames
			if len(names) == 0 {
				names = []string{""}
			}
			for _, g := range r.APIGroups {
				for _, res := range r.Resources {
					for _, n := range names {
						key := res
						if g != "" {
							key += "." + g
						}
						if n != "" {
							key += "/" + n
						}
						if verbs[key] == nil {
							verbs[key] = map[string]bool{}
						}
						for _, v := range r.Verbs {
							verbs[key][v] = true
						}
					}
				}
			}
		}
		for key, vs := range verbs {
			out = append(out, fmt.Sprintf("rbac %s %s %s", scope, strings.Join(slices.Sorted(maps.Keys(vs)), ","), key))
		}
	}
	return out
}

func TestPods(t *testing.T) {
	for name, args := range configs {
		t.Run(name, func(t *testing.T) {
			objs := render(t, args...)
			policies, hooks := map[string]bool{}, map[string]bool{}
			for _, u := range objs {
				hooks[u.GetName()] = hooks[u.GetName()] || u.GetAnnotations()["helm.sh/hook"] != ""
				switch u.GetKind() {
				case "NetworkPolicy":
					policies[as[networkingv1.NetworkPolicy](t, u).Spec.PodSelector.MatchLabels["app.kubernetes.io/name"]] = true
				case "Secret":
					t.Errorf("the release would hold Secret %s", u.GetName())
				}
			}
			pods := podTemplates(t, objs)
			if want := map[string]int{"minimal": 9, "every option": 10, "inventory only": 5}[name]; len(pods) != want {
				t.Fatalf("%d pod templates, want %d: the five components, four hooks and deep discovery when it is on; inventory only has the probe, the engine and three hooks", len(pods), want)
			}
			for name, s := range pods {
				// A hook can run when the release has no other object.
				if hooks[name] && s.PriorityClassName != "" || !hooks[name] && (s.PriorityClassName == "" || !policies[name]) {
					t.Errorf("%s: priority class %q, NetworkPolicy %t", name, s.PriorityClassName, policies[name])
				}
				for _, c := range s.Containers {
					if strings.HasSuffix(c.Image, ":latest") || (!strings.Contains(c.Image, "@sha256:") && !strings.Contains(c.Image[strings.LastIndex(c.Image, "/"):], ":")) {
						t.Errorf("%s: image %s has no fixed version", name, c.Image)
					}
					if c.Resources.Requests.Cpu().IsZero() || c.Resources.Requests.Memory().IsZero() || c.Resources.Limits.Memory().IsZero() {
						t.Errorf("%s/%s: requests %v, limits %v", name, c.Name, c.Resources.Requests, c.Resources.Limits)
					}
				}
			}
		})
	}
}

// Without the operator nothing answers a webhook or acts on a policy, so neither may exist.
func TestInventoryOnly(t *testing.T) {
	for _, tc := range []struct {
		args []string
		jobs string
	}{
		{configs["inventory only"], "Job/valence-create-engine-certificate Job/valence-wait-cleanup"},
		{append(slices.Clone(configs["minimal"]), configs["inventory only"]...), "Job/valence-create-engine-certificate Job/valence-create-signing-key Job/valence-wait-cleanup"},
	} {
		var got []string
		for _, u := range render(t, tc.args...) {
			switch k := u.GetKind(); k {
			case "ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding", "NetworkPolicy", "PriorityClass", "PodDisruptionBudget":
			default:
				got = append(got, k+"/"+u.GetName())
			}
		}
		slices.Sort(got)
		want := "CustomResourceDefinition/workloadcryptosummaries.valence.isochore.github.io DaemonSet/valence-probe DaemonSet/valence-probe-cleanup Deployment/valence-cbom-engine " + tc.jobs + " Service/valence-cbom-engine"
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%v renders\n%s\nwant\n%s", tc.args, s, want)
		}
	}
}

func TestRejectedValues(t *testing.T) {
	repo := configs["minimal"][0]
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no repository":       {nil, "set cbom.ociRepository"},
		"bad repository":      {[]string{"--set=cbom.ociRepository=https://registry.example.com"}, "/cbom/ociRepository"},
		"old Kubernetes":      {[]string{repo, "--kube-version=1.35.8"}, "needs Kubernetes 1.36"},
		"deep inventory":      {[]string{"--set=inventoryOnly=true", "--set=deepDiscovery.enabled=true"}, "deepDiscovery"},
		"latest":              {[]string{repo, "--set=image.tag=latest"}, "/image/tag"},
		"unknown value":       {[]string{repo, "--set=operator.replica=3"}, "replica"},
		"unknown gate":        {[]string{repo, "--set=featureGates.Nope=true"}, "Nope"},
		"namespace list":      {[]string{repo, `--set=envoyGatewayNamespace=a\,b`}, "/envoyGatewayNamespace"},
		"protected namespace": {[]string{repo, "--set=envoyGatewayNamespace=gateways", "--set=operator.namespaces={shop,gateways}"}, "operator.namespaces contains gateways"},
		"bad digest":          {[]string{repo, "--set=probe.digest=sha256:12"}, "/probe/digest"},
		"another namespace":   {[]string{repo, "--namespace=default"}, "valence-system"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := helm(append([]string{"--namespace=valence-system"}, tc.args...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error about %s", err, tc.want)
			}
		})
	}
}
