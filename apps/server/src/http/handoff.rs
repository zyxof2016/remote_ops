//! Authorized field hand-off. No credentials, agent polling, or remote instructions.
use super::{
    manage::{begin, require, response, same, version},
    register::{audit, reserve},
    *,
};
use crate::release::{assemble, stored, Delivery};
use axum::extract::Path;
use serde::Serialize;
use sqlx::Row;
static EXPORT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepare {
    unswitched: bool,
}

pub(super) async fn prepare(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path((key, dev)): Path<(String, String)>,
    h: HeaderMap,
    Json(body): Json<Prepare>,
) -> Api<Response> {
    let _permit = EXPORT.try_acquire().map_err(|_| Problem(429, "busy"))?;
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, "release_manager", None, None).await?;
    let path = format!("/rollouts/{key}/devices/{dev}");
    let expected = version(&h, true)?;
    let fresh = reserve(
        &mut tx,
        &u,
        &h,
        &format!("{path}/prepare"),
        (&body, expected),
        &dev,
    )
    .await?
    .is_none();
    if fresh {
        let (ver,recovery):(i64,bool)=sqlx::query_as("select version::bigint,rollback_of is not null from ops.rollouts where org_id=$1 and rollout_id=$2 for update")
            .bind(&u.org).bind(&key).fetch_one(&mut *tx).await?;
        same(ver, expected)?;
        if !recovery {
            let d = read::locked_device(&mut tx, &u, &dev).await?;
            if body.unswitched
                || d["link"] != "online"
                || d["freshness"] != "fresh"
                || d["degraded"] != false
                || d["services"]
                    .as_array()
                    .is_some_and(|x| x.iter().any(|s| s["health"] != "healthy"))
            {
                return Err(Problem(409, "source_unhealthy"));
            }
        }
        assemble(
            tx,
            u.org,
            dev,
            key,
            Delivery::Console {
                actor: &u.user,
                unswitched: body.unswitched,
            },
        )
        .await
        .map_err(|e| {
            eprintln!("handoff precondition: {e:#}");
            Problem(409, "handoff_blocked")
        })?;
    }
    Ok(response(
        fresh,
        json!({"download":format!("{path}/handoff")}),
    ))
}

// Only fixed, flat filenames and regular files. Ustar is readable by both Windows and Linux tar.
fn append(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    let mut b = [0u8; 512];
    b[..name.len()].copy_from_slice(name.as_bytes());
    b[100..124].copy_from_slice(b"0000600\x000000000\x000000000\0");
    b[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    b[136..148].copy_from_slice(b"00000000000\0");
    b[148..156].fill(b' ');
    b[156] = b'0';
    b[257..265].copy_from_slice(b"ustar\x0000");
    let sum: u32 = b.iter().map(|i| *i as u32).sum();
    b[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    out.extend_from_slice(&b);
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(512), 0);
}

pub(super) async fn download(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path((key, dev)): Path<(String, String)>,
) -> Api<Response> {
    let _permit = EXPORT.try_acquire().map_err(|_| Problem(429, "busy"))?;
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, "release_manager", None, None).await?;
    let row=sqlx::query("select h.profile,t.evidence,r.rollback_of is not null as recovery,r.package_version from ops.deployment_handoffs h
        join ops.rollouts r using(org_id,rollout_id) join ops.rollout_targets t using(org_id,rollout_id,device_id)
        join ops.approvals a using(org_id,approval_id) join ops.devices d using(org_id,device_id)
        where h.org_id=$1 and h.rollout_id=$2 and h.device_id=$3 and t.state='verifying' and d.state='enabled'
        and r.state='running' and a.state='approved' and t.deadline>now() and a.authorized_until>now()
        and ops.allowed(a.org_id,a.applicant,'release_manager',null,null) and ops.allowed(a.org_id,a.reviewer,'approver',null,null)
        and exists(select from ops.deployments p where p.org_id=h.org_id and p.device_id=h.device_id and p.ended_at is null and p.deployment_id=t.deployment_id)
        and exists(select from ops.maintenance_windows w where w.org_id=h.org_id and w.device_id=h.device_id and w.cancelled_at is null and w.starts_at<=now() and w.ends_at>now()) for share of r,t")
        .bind(&u.org).bind(&key).bind(&dev).fetch_optional(&mut *tx).await?.ok_or(Problem(409,"handoff_closed"))?;
    let profile: Value = row.try_get("profile")?;
    let evidence: Value = row.try_get("evidence")?;
    let mut out = Vec::new();
    let target = profile["target"]
        .as_str()
        .ok_or(Problem(409, "handoff_blocked"))?;
    if let Some(v) = row.try_get::<Option<String>, _>("package_version")? {
        let p = stored(&mut tx, &u.org, target, &v, row.try_get("recovery")?)
            .await
            .map_err(|_| Problem(409, "handoff_blocked"))?;
        append(
            &mut out,
            "agent.manifest",
            format!("remote-ops-v1\n{target}\n{v}\n{}\n", p.digest).as_bytes(),
        );
        append(&mut out, "agent.sig", &p.sig);
        append(
            &mut out,
            if target.starts_with("windows") {
                "ops-agent.exe"
            } else {
                "ops-agent"
            },
            &p.bytes,
        );
    }
    append(&mut out, "profile.json", profile.to_string().as_bytes());
    append(&mut out, "previous.json", evidence.to_string().as_bytes());
    append(&mut out,"README.txt","仅限本次审批与维护窗口内的目标设备。核对工单、设备、部署 ID、版本和配置。若含程序，用独立保管的发布公钥核验 agent.manifest 的 Ed25519 签名，并核对程序 SHA-256。保留旧程序、环境与身份目录；仅在现场停服后替换程序、设置执行权限并将 OPS_PROFILE_FILE 指向本次 profile.json 的绝对路径。沿用原证书、状态目录与探针，重启服务，等待控制台持续验收。若失败，暂停后申请原批次回退，禁止复用旧配置档。\n".as_bytes());
    out.resize(out.len() + 1024, 0);
    audit(
        &mut tx,
        &u,
        Some(&dev),
        "download_handoff",
        json!({"rollout_id":key,"deployment":profile["deployment_id"]}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        [
            ("content-type", "application/x-tar"),
            (
                "content-disposition",
                "attachment; filename=remote-ops-handoff.tar",
            ),
            ("cache-control", "no-store"),
        ],
        out,
    )
        .into_response())
}
