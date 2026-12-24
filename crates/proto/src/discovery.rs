// SPDX-License-Identifier: Apache-2.0

//! Discovery of the APIs that a cluster can lack.

/// Whether the API server serves `plural`. `Ok(false)` comes only from a complete resource list of
/// `group_version`. An API server that starts can answer 404 for a group version that it serves
/// a moment later, so that is an error too, and the caller decides what it means.
pub async fn serves(
    client: &kube::Client,
    group_version: &str,
    plural: &str,
) -> Result<bool, kube::Error> {
    let list = client.list_api_group_resources(group_version).await?;
    Ok(list.resources.iter().any(|r| r.name == plural))
}
