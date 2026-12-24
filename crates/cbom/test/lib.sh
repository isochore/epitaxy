# SPDX-License-Identifier: Apache-2.0
#
# The kind cluster with a registry, epitaxy-apiserver and epitaxy-cbom-engine, for the suites that
# need a LiveCBOM. A suite sets cluster, KUBECONFIG, dir (a temporary directory), CBOM_IMAGE,
# APISERVER_IMAGE and PEERS_IMAGE and runs from the repository root.

step() { printf '\n== %s\n' "$*"; }

wait_for() { # <seconds> <description> <command...>
	local t=$1 what=$2
	shift 2
	for _ in $(seq "$t"); do
		if "$@" >/dev/null 2>&1; then return 0; fi
		sleep 1
	done
	echo "timeout: $what" >&2
	"$@" || true
	return 1
}

# The registry password tool and the test peers of the engine, and epitaxy-apiserver.
build_images() {
	step "build images"
	# Only the Go sources are the context: the host target directory is large.
	context() { git ls-files -z --cached --others --exclude-standard go.mod go.sum api internal proto cmd/apiserver crates/cbom/test/peers | tar --null -T - -c; }
	context | docker build -q -t $APISERVER_IMAGE -f cmd/apiserver/Dockerfile - >/dev/null
	context | docker build -q -t $PEERS_IMAGE -f crates/cbom/test/peers/Dockerfile - >/dev/null
}

create_cluster() { # <image...>
	step "create kind cluster $cluster"
	kind create cluster --name $cluster --kubeconfig "$KUBECONFIG" --wait 120s
	# Archives of one platform: kind load docker-image fails on multi-platform images.
	local arch i
	arch=$(docker version --format '{{.Server.Arch}}')
	for i in "$@"; do
		docker save --platform "linux/$arch" -o "$dir/image.tar" "$i"
		kind load image-archive --name $cluster "$dir/image.tar" >/dev/null
	done
	rm -f "$dir/image.tar"
}

pki() {
	step "PKI: internal CA, serving and client certificates, CBOM signing key"
	ca() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=$1" -keyout "$dir/$1.key" -out "$dir/$1.crt" 2>/dev/null; }
	leaf() { # <ca> <name> <subjectAltName>
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" -keyout "$dir/$2.key" -out "$dir/$2.csr" 2>/dev/null
		printf 'subjectAltName=%s\n' "$3" >"$dir/$2.ext"
		openssl x509 -req -in "$dir/$2.csr" -CA "$dir/$1.crt" -CAkey "$dir/$1.key" -CAcreateserial -days 1 -extfile "$dir/$2.ext" -out "$dir/$2.crt" 2>/dev/null
	}
	ca internal
	leaf internal engine DNS:epitaxy-cbom-engine.epitaxy-system.svc
	leaf internal envoy-sim URI:spiffe://cluster.local/ns/envoy-gateway-system/sa/envoy-sim
	leaf internal apiserver DNS:epitaxy-apiserver.epitaxy-system.svc
	leaf internal registry DNS:registry.epitaxy-e2e.svc
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/signing.pem"
	openssl pkey -in "$dir/signing.pem" -pubout -out "$dir/cosign.pub"
	password=$(openssl rand -hex 16)
	docker run --rm $PEERS_IMAGE htpasswd epitaxy "$password" >"$dir/htpasswd"
	printf '{"auths":{"registry.epitaxy-e2e.svc:5000":{"auth":"%s"}}}' "$(printf 'epitaxy:%s' "$password" | base64 -w0)" >"$dir/dockerconfig.json"
}

deploy_engine() {
	step "registry, epitaxy-apiserver and epitaxy-cbom-engine"
	kubectl create namespace epitaxy-e2e >/dev/null
	kubectl create namespace epitaxy-system >/dev/null
	kubectl -n epitaxy-e2e create secret tls registry-tls --cert "$dir/registry.crt" --key "$dir/registry.key" >/dev/null
	kubectl -n epitaxy-e2e create secret generic registry-htpasswd --from-file=htpasswd="$dir/htpasswd" >/dev/null
	kubectl apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: registry, namespace: epitaxy-e2e}
spec:
  selector: {matchLabels: {app: registry}}
  template:
    metadata: {labels: {app: registry}}
    spec:
      containers:
      - name: registry
        image: registry:3@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a
        env:
        - {name: REGISTRY_HTTP_TLS_CERTIFICATE, value: /tls/tls.crt}
        - {name: REGISTRY_HTTP_TLS_KEY, value: /tls/tls.key}
        - {name: REGISTRY_AUTH, value: htpasswd}
        - {name: REGISTRY_AUTH_HTPASSWD_REALM, value: epitaxy-e2e}
        - {name: REGISTRY_AUTH_HTPASSWD_PATH, value: /auth/htpasswd}
        volumeMounts:
        - {name: tls, mountPath: /tls}
        - {name: auth, mountPath: /auth}
      volumes:
      - {name: tls, secret: {secretName: registry-tls}}
      - {name: auth, secret: {secretName: registry-htpasswd}}
---
apiVersion: v1
kind: Service
metadata: {name: registry, namespace: epitaxy-e2e}
spec:
  selector: {app: registry}
  ports: [{port: 5000, targetPort: 5000}]
EOF
	for ns in epitaxy-system payments envoy-gateway-system; do kubectl get namespace $ns >/dev/null 2>&1 || kubectl create namespace $ns >/dev/null; done
	kubectl -n epitaxy-system create configmap epitaxy-internal-ca --from-file=ca.crt="$dir/internal.crt" >/dev/null
	kubectl -n envoy-gateway-system create configmap epitaxy-internal-ca --from-file=ca.crt="$dir/internal.crt" >/dev/null
	kubectl -n epitaxy-system create configmap epitaxy-cbom-registry-ca --from-file=ca.crt="$dir/internal.crt" >/dev/null
	kubectl -n epitaxy-system create configmap epitaxy-cbom-signing-pub --from-file=cosign.pub="$dir/cosign.pub" >/dev/null
	kubectl -n epitaxy-system create secret tls epitaxy-cbom-engine-tls --cert "$dir/engine.crt" --key "$dir/engine.key" >/dev/null
	kubectl -n epitaxy-system create secret tls epitaxy-apiserver-tls --cert "$dir/apiserver.crt" --key "$dir/apiserver.key" >/dev/null
	kubectl -n epitaxy-system create secret generic epitaxy-cbom-signing --from-file=key.pem="$dir/signing.pem" >/dev/null
	kubectl -n epitaxy-system create secret generic epitaxy-cbom-registry --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson="$dir/dockerconfig.json" >/dev/null
	kubectl -n epitaxy-system create secret generic epitaxy-cbom-registry-pull --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson="$dir/dockerconfig.json" >/dev/null
	kubectl -n epitaxy-system create secret generic other-secret --from-literal=x=y >/dev/null
	kubectl -n envoy-gateway-system create secret tls envoy-sim-telemetry --cert "$dir/envoy-sim.crt" --key "$dir/envoy-sim.key" >/dev/null
	kubectl apply -f config/crd -f config/apiserver >/dev/null
	kubectl -n epitaxy-system set image deployment/epitaxy-apiserver epitaxy-apiserver=$APISERVER_IMAGE >/dev/null
	kubectl patch apiservice v1alpha1.agility.epitaxy.isochore.github.io --type=merge -p "{\"spec\":{\"caBundle\":\"$(base64 -w0 <"$dir/internal.crt")\"}}" >/dev/null
	sed "s|CBOM_IMAGE|$CBOM_IMAGE|" crates/cbom/test/engine.yaml | kubectl apply -f - >/dev/null
}
