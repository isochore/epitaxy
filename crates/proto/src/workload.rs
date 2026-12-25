// SPDX-License-Identifier: Apache-2.0

//! The workload of a pod. The probe names it in each flow and the engine checks the name against
//! its own pods, so both use this rule. It reads only the pod.

use k8s_openapi::api::core::v1::Pod;

/// Age of the scheduled time of a CronJob pod at which it still belongs to the CronJob. A pod
/// starts late after an outage of the controller or a retry. The limit keeps the Job
/// `report-20261224` a Job.
const MAX_START_DELAY_MINUTES: i64 = 30 * 24 * 60;

/// The longest name of an API object. The API server does not check it in an owner reference.
const MAX_OWNER_NAME: usize = 253;

/// Kind and name of the workload: the Deployment of the ReplicaSet (by the `pod-template-hash`
/// label), the CronJob of the Job, the StatefulSet, DaemonSet or Job, or the pod itself.
pub fn of_pod(p: &Pod) -> (&'static str, String) {
    let m = &p.metadata;
    let owner = m
        .owner_references
        .iter()
        .flatten()
        .find(|o| o.controller == Some(true))
        .filter(|o| o.name.len() <= MAX_OWNER_NAME);
    let found = owner.and_then(|o| match o.kind.as_str() {
        "ReplicaSet" => {
            let hash = m.labels.as_ref()?.get("pod-template-hash")?;
            let name = o.name.strip_suffix(hash)?.strip_suffix('-')?;
            Some(("Deployment", name.to_owned()))
        }
        "StatefulSet" => Some(("StatefulSet", o.name.clone())),
        "DaemonSet" => Some(("DaemonSet", o.name.clone())),
        "Job" => Some(match cron_job(p, &o.name) {
            Some(name) => ("CronJob", name.to_owned()),
            None => ("Job", o.name.clone()),
        }),
        _ => None,
    });
    found.unwrap_or_else(|| ("Pod", m.name.clone().unwrap_or_default()))
}

/// The CronJob controller names a Job `<CronJob>-<scheduled time in minutes since 1970>`. The pod
/// has no other trace of the CronJob, and to read the Job needs a further privilege.
fn cron_job<'a>(p: &Pod, job: &'a str) -> Option<&'a str> {
    let (name, minutes) = job.rsplit_once('-')?;
    let created = p.metadata.creation_timestamp.as_ref()?.0.as_second() / 60;
    // The clocks of the controller and the API server can differ by some minutes.
    let delay = created + 5 - minutes.parse::<i64>().ok()?;
    (0..=MAX_START_DELAY_MINUTES)
        .contains(&delay)
        .then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn owners() {
        let of = |kind: &str, owner: &str| {
            let p: Pod = serde_json::from_value(json!({"metadata": {
                "name": "web-7d9f-abcde", "creationTimestamp": "2026-12-23T12:00:05Z",
                "labels": {"pod-template-hash": "7d9f"},
                "ownerReferences": [{"apiVersion": "v1", "kind": kind, "name": owner, "uid": "o", "controller": true}],
            }}))
            .unwrap();
            of_pod(&p)
        };
        // 2026-12-23T12:00Z is minute 29,967,120.
        for (kind, owner, want) in [
            ("ReplicaSet", "web-7d9f", ("Deployment", "web")),
            ("ReplicaSet", "other", ("Pod", "web-7d9f-abcde")),
            ("StatefulSet", "db", ("StatefulSet", "db")),
            ("DaemonSet", "agent", ("DaemonSet", "agent")),
            ("Workflow", "build", ("Pod", "web-7d9f-abcde")),
            ("Job", "backup-29967120", ("CronJob", "backup")),
            ("Job", "daily-backup-29967115", ("CronJob", "daily-backup")),
            ("Job", "backup-29967130", ("Job", "backup-29967130")),
            ("Job", "report-20261223", ("Job", "report-20261223")),
            ("Job", "migrate-2", ("Job", "migrate-2")),
            ("Job", "migrate", ("Job", "migrate")),
        ] {
            let (k, n) = of(kind, owner);
            assert_eq!((k, n.as_str()), want, "{kind} {owner}");
        }
        assert_eq!(of_pod(&Pod::default()), ("Pod", String::new()));
        // The API server does not limit the name in an owner reference.
        let (max, long) = ("d".repeat(253), "d".repeat(254));
        assert_eq!(of("StatefulSet", &max), ("StatefulSet", max.clone()));
        assert_eq!(of("StatefulSet", &long).0, "Pod");
    }
}
