//! Local v2-only ROMbuilder receipt guard. No bootstrap, cached admission or network publisher.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::signature::{UnparsedPublicKey, ED25519};
use std::io::Read;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

type Checkpoint = (i64, String, String, Option<String>);

// Typed, closed maps reject duplicate and unknown keys before canonicalization.
macro_rules! closed {
    ($name:ident { $($field:ident : $kind:ty),* $(,)? }) => {
        #[derive(Deserialize, PartialEq)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct $name { $($field: $kind),* }
    };
}

closed!(Trust {
    key_id: String,
    public_key: String,
    publication: Publication,
    network_ids: [String; 3],
});
closed!(Envelope {
    payload: Payload,
    signature: String
});
closed!(Payload {
    schema: String,
    issuer: String,
    key_id: String,
    activation_id: String,
    generation: i64,
    state: String,
    issued_at: String,
    expires_at: String,
    target: Target,
    controller: Controller,
    artifact: Artifact,
    image: Image,
    publication: Publication,
    runtime: Runtime,
    rollback: Rollback,
});
closed!(Target {
    repository: String,
    environment: String,
    component_id: String,
    project_id: String
});
closed!(Controller {
    revision: String,
    tree: String,
    artifact_sha256: String
});
closed!(Artifact {
    source_revision: String,
    source_tree: String,
    build_id: String,
    build_output_sha256: String,
    manifest_sha256: String,
    import_receipt_sha256: String,
});
closed!(Image {
    image_ref: String,
    image_id: String
});
closed!(Publication {
    control_api_image_id: String,
    worker_image_id: String,
    catalog_revision: String,
    catalog_sha256: String,
    configuration_sha256: String,
    recipient_instance_id: String,
    dataplane_image_id: String,
});
closed!(Runtime {
    compose_project: String,
    service: String,
    container_id: String,
    image_id: String,
    network_ids: [String; 3],
    attestation_sha256: String,
});
// Required keys whose value may be null. Reject every other non-string below.
closed!(Rollback {
    previous_activation_receipt_sha256: Value,
    previous_image_id: Value,
    rollback_receipt_sha256: Value,
});

fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn image(id: &str) -> bool {
    id.strip_prefix("sha256:").is_some_and(|s| hex(s, 64))
}

fn timestamp(s: &str) -> Option<OffsetDateTime> {
    if s.len() != 20
        || s.as_bytes()[10] != b'T'
        || !s.ends_with('Z')
        || s.starts_with("0000")
        || s.ends_with(":60Z")
    {
        return None;
    }
    OffsetDateTime::parse(s, &Rfc3339).ok()
}

fn valid_target(p: &Payload, t: &Trust) -> bool {
    let a = &p.artifact;
    let r = &p.runtime;
    let b = &p.publication;
    let tag = format!(
        "gitea.example.com/jens/itworx-mcp-hub/connector-rombuilder:{}-controller-build-{}@sha256:",
        a.source_revision, a.build_id
    );
    p.schema == "itworx.mcp-hub-optional-activation-receipt/v2"
        && p.issuer == "itworx-appops"
        && p.key_id == t.key_id
        && valid(&p.key_id, 64, "-")
        && !p.key_id.starts_with('-')
        && !p.key_id.bytes().any(|b| b.is_ascii_uppercase())
        && hex(&p.activation_id, 32)
        && matches!(p.state.as_str(), "active" | "revoked")
        && p.target.repository == "Jens/ITWorx_MCP_Hub"
        && p.target.environment == "production"
        && p.target.component_id == "connector-rombuilder"
        && p.target.project_id == "tower/itworx-mcp-hub-rombuilder"
        && hex(&p.controller.tree, 40)
        && hex(&p.controller.revision, 40)
        && hex(&p.controller.artifact_sha256, 64)
        && hex(&a.source_revision, 40)
        && hex(&a.source_tree, 40)
        && Uuid::parse_str(&a.build_id).is_ok_and(|id| {
            id.to_string() == a.build_id && id.as_bytes()[6] >> 4 == 4 && id.as_bytes()[8] >> 6 == 2
        })
        && hex(&a.build_output_sha256, 64)
        && hex(&a.manifest_sha256, 64)
        && hex(&a.import_receipt_sha256, 64)
        && p.image
            .image_ref
            .strip_prefix(&tag)
            .is_some_and(|d| hex(d, 64))
        && image(&p.image.image_id)
        && p.image.image_id == r.image_id
        && b == &t.publication
        && b.catalog_revision == a.source_revision
        && image(&b.control_api_image_id)
        && image(&b.worker_image_id)
        && image(&b.dataplane_image_id)
        && hex(&b.catalog_sha256, 64)
        && hex(&b.configuration_sha256, 64)
        && hex(&b.recipient_instance_id, 32)
        && r.compose_project == "itworx-rombuilder-mcp"
        && r.service == "connector-rombuilder"
        && hex(&r.container_id, 64)
        && hex(&r.attestation_sha256, 64)
        && r.network_ids == t.network_ids
        && r.network_ids.iter().all(|id| hex(id, 64))
        && r.network_ids[0] < r.network_ids[1]
        && r.network_ids[1] < r.network_ids[2]
}

fn transition(old: &Checkpoint, next: &Checkpoint) -> bool {
    old.0 > 0
        && hex(&old.1, 32)
        && hex(&old.2, 64)
        && old.3.as_ref().is_none_or(|v| hex(v, 64))
        && (next.0 > old.0 || next == old)
        && (old.3.is_none() || next.3.is_some())
        && (next.3.is_none() || old.3 == next.3 || old.1 != next.1)
}

fn verify(
    raw: &[u8],
    trust: &Trust,
    old: &Checkpoint,
    now: OffsetDateTime,
) -> Option<(Checkpoint, bool, OffsetDateTime)> {
    let envelope: Envelope = serde_json::from_slice(raw).ok()?;
    let p = envelope.payload;
    if !valid_target(&p, trust) {
        return None;
    }
    let mut doc: Value = serde_json::from_slice(raw).ok()?;
    doc.sort_all_objects();
    let key = URL_SAFE_NO_PAD.decode(&trust.public_key).ok()?;
    let signature = URL_SAFE_NO_PAD.decode(&envelope.signature).ok()?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&serde_json::to_vec(&doc["payload"]).ok()?, &signature)
        .ok()?;
    let issued = timestamp(&p.issued_at)?;
    let expires = timestamp(&p.expires_at)?;
    if issued >= expires
        || expires - issued > time::Duration::minutes(15)
        || issued > now + time::Duration::seconds(60)
        || expires <= now
    {
        return None;
    }
    let prev = &p.rollback;
    if prev.previous_image_id.is_null() {
        if p.generation != 1
            || !prev.previous_activation_receipt_sha256.is_null()
            || !prev.rollback_receipt_sha256.is_null()
        {
            return None;
        }
    } else if !image(prev.previous_image_id.as_str()?)
        || !hex(prev.previous_activation_receipt_sha256.as_str()?, 64)
    {
        return None;
    }
    let rollback = if prev.rollback_receipt_sha256.is_null() {
        None
    } else {
        let v = prev.rollback_receipt_sha256.as_str()?;
        if !hex(v, 64) {
            return None;
        }
        Some(v.to_owned())
    };
    let digest = format!("{:x}", Sha256::digest(serde_json::to_vec(&doc).ok()?));
    let next = (p.generation, p.activation_id, digest, rollback);
    transition(old, &next).then_some((next, p.state == "active", expires))
}

fn read_input(name: &str) -> Option<Vec<u8>> {
    let path = std::path::Path::new("/run/hub/rombuilder").join(name);
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(32769)
        .read_to_end(&mut bytes)
        .ok()?;
    (1..=32768).contains(&bytes.len()).then_some(bytes)
}

pub async fn require_active(db: &sqlx::PgPool) -> Result<(), Failure> {
    let (trust, raw) = tokio::task::spawn_blocking(|| {
        let trust: Trust = serde_json::from_slice(&read_input("trust.json")?).ok()?;
        Some((trust, read_input("receipt.json")?))
    })
    .await
    .map_err(|_| DENIED)?
    .ok_or(DENIED)?;
    let old: Checkpoint = sqlx::query_as(
        "SELECT generation,activation_id::text,receipt_sha256::text,rollback_receipt_sha256::text
         FROM rombuilder_activation_checkpoint WHERE id=1",
    )
    .fetch_one(db)
    .await
    .map_err(|_| DENIED)?;
    let checked = OffsetDateTime::now_utc();
    let (next, active, expires) = verify(&raw, &trust, &old, checked).ok_or(DENIED)?;
    let mut tx = db.begin().await.map_err(|_| DENIED)?;
    sqlx::query("SET LOCAL synchronous_commit = 'on'")
        .execute(&mut *tx)
        .await
        .map_err(|_| DENIED)?;
    let fsync: String = sqlx::query_scalar("SHOW fsync")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| DENIED)?;
    if fsync != "on" {
        return Err(DENIED);
    }
    let result = sqlx::query(
        "UPDATE rombuilder_activation_checkpoint SET generation=$1,activation_id=$2,
         receipt_sha256=$3,rollback_receipt_sha256=$4 WHERE id=1 AND generation=$5
         AND activation_id=$6 AND receipt_sha256=$7 AND rollback_receipt_sha256 IS NOT DISTINCT FROM $8"
    ).bind(next.0).bind(next.1).bind(next.2).bind(next.3)
        .bind(old.0).bind(old.1).bind(old.2).bind(old.3)
        .execute(&mut *tx).await.map_err(|_| DENIED)?;
    if result.rows_affected() != 1 {
        return Err(DENIED);
    }
    // A verified revocation must also advance the durable watermark.
    tx.commit().await.map_err(|_| DENIED)?;
    let admitted = OffsetDateTime::now_utc();
    if !active || admitted < checked || admitted >= expires {
        return Err(DENIED);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn monotonic_watermark() {
        let old = (2, "a".repeat(32), "b".repeat(64), Some("c".repeat(64)));
        assert!(transition(&old, &old));
        let mut next = old.clone();
        next.2 = "d".repeat(64);
        assert!(!transition(&old, &next));
        next.0 = 3;
        assert!(transition(&old, &next));
        next.3 = None;
        assert!(!transition(&old, &next));
        next.3 = Some("e".repeat(64));
        assert!(!transition(&old, &next));
        next.1 = "f".repeat(32);
        assert!(transition(&old, &next));
    }

    #[test]
    fn strict_utc_and_unique_fields() {
        assert!(timestamp("2026-12-18T00:00:00Z").is_some());
        assert!(timestamp("2026-12-18T00:00:00.1Z").is_none());
        assert!(timestamp("2026-12-18T00:00:00+00:00").is_none());
        let target = r#"{"repository":"x","repository":"y","environment":"x","componentId":"x","projectId":"x"}"#;
        assert!(serde_json::from_str::<Target>(target).is_err());
    }
}
