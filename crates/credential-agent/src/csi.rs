// SPDX-License-Identifier: Apache-2.0

//! The `csi.epitaxy.isochore.github.io` node plugin for ephemeral inline volumes.
//!
//! The node-driver-registrar sidecar registers the plugin with the kubelet. The kubelet dials the
//! registration socket with the socket path as the HTTP/2 `:authority`, which h2 rejects, so a
//! tonic server cannot serve that socket. The kubelet CSI client and the registrar send
//! `localhost`.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use k8s_openapi::api::core::v1::Pod;
use kube::Api;
use proto::channel::Authenticator;
use serde::Deserialize;
use tonic::{Request, Response, Status};

use crate::agent::{Agent, Mode, PolicyKey, VolumeSpec, dns_subdomain};
use pb::csi::v1 as csi;
use pb::csi::v1::volume_capability::AccessType;

pub mod pb {
    pub mod csi {
        pub mod v1 {
            tonic::include_proto!("csi.v1");
        }
    }
}

pub const DRIVER: &str = "csi.epitaxy.isochore.github.io";
const TOKENS: &str = "csi.storage.k8s.io/serviceAccount.tokens";
const CTX: &str = "csi.storage.k8s.io/";

#[derive(Debug, PartialEq, Eq)]
pub struct Publish {
    pub volume_id: String,
    pub target: PathBuf,
    pub mode: Mode,
    pub policy: PolicyKey,
    pub pod_namespace: String,
    pub pod_name: String,
    pub pod_uid: String,
    pub service_account: String,
    pub token: String,
}

fn invalid(msg: impl Into<String>) -> Status {
    Status::invalid_argument(msg)
}

fn valid_volume_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn valid_uid(uid: &str) -> bool {
    uid.len() == 36
        && uid.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// The only target path that the kubelet uses for an ephemeral volume of pod `uid`:
/// `<kubelet>/pods/<uid>/volumes/kubernetes.io~csi/<volume>/mount`.
fn check_target(kubelet_dir: &Path, target: &str, uid: Option<&str>) -> Result<PathBuf, Status> {
    let path = Path::new(target);
    let rel = path
        .strip_prefix(kubelet_dir.join("pods"))
        .map_err(|_| invalid("target path is outside the kubelet pods directory"))?;
    let parts: Vec<&str> = rel
        .components()
        .map(|c| match c {
            Component::Normal(s) => s
                .to_str()
                .ok_or_else(|| invalid("target path is not UTF-8")),
            _ => Err(invalid("target path has a relative component")),
        })
        .collect::<Result<_, _>>()?;
    match parts.as_slice() {
        [u, "volumes", "kubernetes.io~csi", vol, "mount"]
            if valid_uid(u)
                && uid.is_none_or(|x| x == *u)
                && vol.len() <= 63
                && dns_subdomain(vol) =>
        {
            Ok(path.to_owned())
        }
        _ => Err(invalid(format!(
            "target path {target:?} is not a CSI volume of the pod"
        ))),
    }
}

#[derive(Deserialize)]
struct Token {
    token: String,
}

/// Validates a `NodePublishVolumeRequest` without trusting any of its fields.
pub fn parse_publish(
    kubelet_dir: &Path,
    r: &csi::NodePublishVolumeRequest,
) -> Result<Publish, Status> {
    if !valid_volume_id(&r.volume_id) {
        return Err(invalid("invalid volume ID"));
    }
    match r
        .volume_capability
        .as_ref()
        .and_then(|c| c.access_type.as_ref())
    {
        Some(AccessType::Mount(_)) => {}
        _ => return Err(invalid("only mount volumes are supported")),
    }
    let ctx = &r.volume_context;
    let get = |k: &str| {
        ctx.get(k)
            .map(String::as_str)
            .ok_or_else(|| invalid(format!("volume context has no {k}")))
    };
    if get("csi.storage.k8s.io/ephemeral")? != "true" {
        return Err(invalid("only ephemeral inline volumes are supported"));
    }
    if let Some(k) = ctx
        .keys()
        .find(|k| !k.starts_with(CTX) && !["mode", "policy"].contains(&k.as_str()))
    {
        return Err(invalid(format!("unknown volume attribute {k:?}")));
    }
    let mode = match get("mode")? {
        "sds" => Mode::Sds,
        "telemetry" => Mode::Telemetry,
        "files" => Mode::Files,
        m => {
            return Err(invalid(format!(
                "mode {m:?} is not sds, telemetry or files"
            )));
        }
    };
    let policy = PolicyKey::parse(get("policy")?).map_err(invalid)?;
    let (pod_namespace, pod_name) = (
        get("csi.storage.k8s.io/pod.namespace")?,
        get("csi.storage.k8s.io/pod.name")?,
    );
    let (pod_uid, service_account) = (
        get("csi.storage.k8s.io/pod.uid")?,
        get("csi.storage.k8s.io/serviceAccount.name")?,
    );
    if !(dns_subdomain(pod_namespace)
        && dns_subdomain(pod_name)
        && dns_subdomain(service_account)
        && valid_uid(pod_uid))
    {
        return Err(invalid("invalid pod identity in the volume context"));
    }
    let target = check_target(kubelet_dir, &r.target_path, Some(pod_uid))?;
    let tokens: BTreeMap<String, Token> = r
        .secrets
        .get(TOKENS)
        .ok_or_else(|| {
            invalid("no ServiceAccount token in the secrets; set serviceAccountTokenInSecrets")
        })
        .and_then(|t| {
            serde_json::from_str(t).map_err(|_| invalid("malformed ServiceAccount tokens"))
        })?;
    let token = tokens
        .into_iter()
        .find(|(aud, _)| aud == DRIVER)
        .map(|(_, t)| t.token)
        .ok_or_else(|| invalid("no token for audience csi.epitaxy.isochore.github.io"))?;
    Ok(Publish {
        volume_id: r.volume_id.clone(),
        target,
        mode,
        policy,
        pod_namespace: pod_namespace.into(),
        pod_name: pod_name.into(),
        pod_uid: pod_uid.into(),
        service_account: service_account.into(),
        token,
    })
}

pub struct Driver {
    agent: Arc<Agent>,
    auth: Authenticator,
    kube: kube::Client,
}

impl Driver {
    pub fn new(agent: Arc<Agent>, kube: kube::Client) -> Arc<Self> {
        Arc::new(Self {
            agent,
            auth: Authenticator::new(kube.clone(), DRIVER),
            kube,
        })
    }

    /// Checks that the token belongs to the pod of the request and that the pod runs here.
    async fn authorize(&self, p: &Publish) -> Result<Option<u32>, Status> {
        let pod = self.auth.review(&p.token).await?;
        if (
            pod.uid.as_str(),
            pod.namespace.as_str(),
            pod.name.as_str(),
            pod.service_account.as_str(),
        ) != (
            p.pod_uid.as_str(),
            p.pod_namespace.as_str(),
            p.pod_name.as_str(),
            p.service_account.as_str(),
        ) {
            return Err(Status::permission_denied(
                "the token belongs to another pod",
            ));
        }
        if pod.node_name != self.agent.cfg.node_name {
            return Err(Status::permission_denied(format!(
                "pod runs on node {}",
                pod.node_name
            )));
        }
        let spec = Api::<Pod>::namespaced(self.kube.clone(), &p.pod_namespace)
            .get(&p.pod_name)
            .await
            .map_err(|e| Status::unavailable(format!("read pod: {e}")))?
            .spec;
        let gid = spec
            .and_then(|s| s.security_context)
            .and_then(|s| s.fs_group);
        gid.map(|g| u32::try_from(g).map_err(|_| invalid("fsGroup out of range")))
            .transpose()
    }
}

#[tonic::async_trait]
impl csi::identity_server::Identity for Arc<Driver> {
    async fn get_plugin_info(
        &self,
        _: Request<csi::GetPluginInfoRequest>,
    ) -> Result<Response<csi::GetPluginInfoResponse>, Status> {
        Ok(Response::new(csi::GetPluginInfoResponse {
            name: DRIVER.into(),
            vendor_version: env!("CARGO_PKG_VERSION").into(),
            manifest: Default::default(),
        }))
    }

    async fn get_plugin_capabilities(
        &self,
        _: Request<csi::GetPluginCapabilitiesRequest>,
    ) -> Result<Response<csi::GetPluginCapabilitiesResponse>, Status> {
        Ok(Response::new(csi::GetPluginCapabilitiesResponse::default()))
    }

    async fn probe(
        &self,
        _: Request<csi::ProbeRequest>,
    ) -> Result<Response<csi::ProbeResponse>, Status> {
        Ok(Response::new(csi::ProbeResponse { ready: Some(true) }))
    }
}

#[tonic::async_trait]
impl csi::node_server::Node for Arc<Driver> {
    async fn node_publish_volume(
        &self,
        req: Request<csi::NodePublishVolumeRequest>,
    ) -> Result<Response<csi::NodePublishVolumeResponse>, Status> {
        let p = parse_publish(&self.agent.cfg.kubelet_dir, req.get_ref())
            .inspect_err(|e| tracing::warn!(error = %e.message(), "reject NodePublishVolume"))?;
        let fs_group = self
            .authorize(&p)
            .await
            .inspect_err(|e| tracing::warn!(volume = %p.volume_id, error = %e.message(), "reject NodePublishVolume"))?;
        let spec = VolumeSpec {
            volume_id: p.volume_id,
            target: p.target,
            mode: p.mode,
            policy: p.policy,
            pod_namespace: p.pod_namespace,
            pod_name: p.pod_name,
            pod_uid: p.pod_uid,
            fs_group,
        };
        self.agent.publish(spec).await?;
        Ok(Response::new(csi::NodePublishVolumeResponse::default()))
    }

    async fn node_unpublish_volume(
        &self,
        req: Request<csi::NodeUnpublishVolumeRequest>,
    ) -> Result<Response<csi::NodeUnpublishVolumeResponse>, Status> {
        let r = req.get_ref();
        if !valid_volume_id(&r.volume_id) {
            return Err(invalid("invalid volume ID"));
        }
        let target = check_target(&self.agent.cfg.kubelet_dir, &r.target_path, None)?;
        self.agent.unpublish(&r.volume_id, &target).await?;
        Ok(Response::new(csi::NodeUnpublishVolumeResponse::default()))
    }

    async fn node_get_capabilities(
        &self,
        _: Request<csi::NodeGetCapabilitiesRequest>,
    ) -> Result<Response<csi::NodeGetCapabilitiesResponse>, Status> {
        Ok(Response::new(csi::NodeGetCapabilitiesResponse::default()))
    }

    async fn node_get_info(
        &self,
        _: Request<csi::NodeGetInfoRequest>,
    ) -> Result<Response<csi::NodeGetInfoResponse>, Status> {
        Ok(Response::new(csi::NodeGetInfoResponse {
            node_id: self.agent.cfg.node_name.clone(),
            ..Default::default()
        }))
    }

    async fn node_stage_volume(
        &self,
        _: Request<csi::NodeStageVolumeRequest>,
    ) -> Result<Response<csi::NodeStageVolumeResponse>, Status> {
        Err(Status::unimplemented("no staging"))
    }

    async fn node_unstage_volume(
        &self,
        _: Request<csi::NodeUnstageVolumeRequest>,
    ) -> Result<Response<csi::NodeUnstageVolumeResponse>, Status> {
        Err(Status::unimplemented("no staging"))
    }

    async fn node_get_volume_stats(
        &self,
        _: Request<csi::NodeGetVolumeStatsRequest>,
    ) -> Result<Response<csi::NodeGetVolumeStatsResponse>, Status> {
        Err(Status::unimplemented("no volume stats"))
    }

    async fn node_expand_volume(
        &self,
        _: Request<csi::NodeExpandVolumeRequest>,
    ) -> Result<Response<csi::NodeExpandVolumeResponse>, Status> {
        Err(Status::unimplemented("no expansion"))
    }

    async fn node_get_volume_health(
        &self,
        _: Request<csi::NodeGetVolumeHealthRequest>,
    ) -> Result<Response<csi::NodeGetVolumeHealthResponse>, Status> {
        Err(Status::unimplemented("no volume health"))
    }

    async fn node_get_storage_health(
        &self,
        _: Request<csi::NodeGetStorageHealthRequest>,
    ) -> Result<Response<csi::NodeGetStorageHealthResponse>, Status> {
        Err(Status::unimplemented("no storage health"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

    fn request() -> csi::NodePublishVolumeRequest {
        let ctx = [
            ("csi.storage.k8s.io/ephemeral", "true"),
            ("csi.storage.k8s.io/pod.name", "web-0"),
            ("csi.storage.k8s.io/pod.namespace", "shop"),
            ("csi.storage.k8s.io/pod.uid", UID),
            ("csi.storage.k8s.io/serviceAccount.name", "web"),
            ("mode", "files"),
            ("policy", "shop/web-pqc"),
        ];
        csi::NodePublishVolumeRequest {
            volume_id: "csi-3f5e".into(),
            target_path: format!(
                "/var/lib/kubelet/pods/{UID}/volumes/kubernetes.io~csi/certs/mount"
            ),
            volume_capability: Some(csi::VolumeCapability {
                access_type: Some(AccessType::Mount(Default::default())),
                ..Default::default()
            }),
            volume_context: ctx
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            secrets: [(
                TOKENS.to_string(),
                r#"{"csi.epitaxy.isochore.github.io":{"token":"t","expirationTimestamp":"2026-12-20T10:00:00Z"}}"#
                    .to_string(),
            )]
            .into(),
            ..Default::default()
        }
    }

    fn kubelet() -> &'static Path {
        Path::new("/var/lib/kubelet")
    }

    #[test]
    fn valid_request() {
        let p = parse_publish(kubelet(), &request()).unwrap();
        assert_eq!(
            (p.mode, p.policy, p.token.as_str()),
            (Mode::Files, PolicyKey::new("shop", "web-pqc").unwrap(), "t")
        );
        let mut r = request();
        r.volume_context.insert("mode".into(), "telemetry".into());
        assert_eq!(parse_publish(kubelet(), &r).unwrap().mode, Mode::Telemetry);
    }

    #[test]
    fn hostile_requests_are_rejected() {
        let ctx = |k: &'static str, v: &'static str| {
            move |r: &mut csi::NodePublishVolumeRequest| {
                _ = r.volume_context.insert(k.into(), v.into())
            }
        };
        type Edit = Box<dyn Fn(&mut csi::NodePublishVolumeRequest)>;
        let cases: Vec<(&str, Edit)> = vec![
            (
                "traversal in target",
                Box::new(|r| {
                    r.target_path = format!(
                        "/var/lib/kubelet/pods/{UID}/volumes/kubernetes.io~csi/../../../../etc/mount"
                    )
                }),
            ),
            (
                "target of another pod",
                Box::new(|r| {
                    r.target_path = "/var/lib/kubelet/pods/11111111-2222-3333-4444-555555555555/volumes/kubernetes.io~csi/certs/mount".into()
                }),
            ),
            (
                "target outside kubelet",
                Box::new(|r| {
                    r.target_path = format!("/etc/pods/{UID}/volumes/kubernetes.io~csi/certs/mount")
                }),
            ),
            (
                "target not a mount dir",
                Box::new(|r| {
                    r.target_path =
                        format!("/var/lib/kubelet/pods/{UID}/volumes/kubernetes.io~csi/certs")
                }),
            ),
            (
                "policy traversal",
                Box::new(ctx("policy", "../../etc/passwd")),
            ),
            ("policy without namespace", Box::new(ctx("policy", "web"))),
            ("policy with slash", Box::new(ctx("policy", "shop/web/x"))),
            ("policy upper case", Box::new(ctx("policy", "shop/Web"))),
            ("unknown mode", Box::new(ctx("mode", "both"))),
            ("unknown attribute", Box::new(ctx("tls", "x"))),
            (
                "not ephemeral",
                Box::new(ctx("csi.storage.k8s.io/ephemeral", "false")),
            ),
            (
                "bad pod uid",
                Box::new(ctx("csi.storage.k8s.io/pod.uid", "../x")),
            ),
            (
                "bad namespace",
                Box::new(ctx("csi.storage.k8s.io/pod.namespace", "a/b")),
            ),
            (
                "volume id traversal",
                Box::new(|r| r.volume_id = "../fence/x".into()),
            ),
            (
                "volume id hidden",
                Box::new(|r| r.volume_id = ".probe".into()),
            ),
            (
                "block volume",
                Box::new(|r| {
                    r.volume_capability = Some(csi::VolumeCapability {
                        access_type: Some(AccessType::Block(Default::default())),
                        ..Default::default()
                    })
                }),
            ),
            ("no token", Box::new(|r| r.secrets.clear())),
            (
                "token for another audience",
                Box::new(|r| {
                    _ = r
                        .secrets
                        .insert(TOKENS.into(), r#"{"other":{"token":"t"}}"#.into())
                }),
            ),
            (
                "malformed tokens",
                Box::new(|r| _ = r.secrets.insert(TOKENS.into(), "t".into())),
            ),
        ];
        for (name, edit) in cases {
            let mut r = request();
            edit(&mut r);
            let e = parse_publish(kubelet(), &r).unwrap_err();
            assert_eq!(e.code(), tonic::Code::InvalidArgument, "{name}: {e}");
        }
    }

    #[test]
    fn unpublish_target_checks() {
        assert!(
            check_target(
                kubelet(),
                &format!("/var/lib/kubelet/pods/{UID}/volumes/kubernetes.io~csi/certs/mount"),
                None
            )
            .is_ok()
        );
        assert!(
            check_target(
                kubelet(),
                "/var/lib/kubelet/pods/x/volumes/kubernetes.io~csi/certs/mount",
                None
            )
            .is_err()
        );
        assert!(
            check_target(
                kubelet(),
                &format!("/var/lib/kubelet/pods/{UID}/volumes/kubernetes.io~csi/./mount"),
                None
            )
            .is_err()
        );
    }
}
