//! Server-owned adapters. Plans contain an immutable route, never a caller-supplied URL.
use super::*;

pub(super) trait AccessProvider: Send + Sync {
    fn gateway(&self) -> &Gateway;
    fn host(&self) -> Option<&host::Policy> {
        None
    }
    fn permits(&self, actor: &str) -> bool;
    fn launch(&self) -> Value;
    fn replay(&self, recording: &str) -> String {
        format!("{}/recordings/{recording}", self.gateway().origin)
    }
}
impl AccessProvider for Gateway {
    fn gateway(&self) -> &Gateway {
        self
    }
    fn permits(&self, actor: &str) -> bool {
        #[cfg(unix)]
        if let Some(settings) = &self.sandbox {
            return settings.actor == actor;
        }
        let _ = actor;
        true
    }
    fn launch(&self) -> Value {
        if self.isolated() {
            json!({"isolated":true})
        } else {
            json!({"url":format!("{}/launch", self.origin)})
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Named {
    id: String,
    actors: Vec<String>,
    gateway: Gateway,
    host: Option<host::Policy>,
}
impl AccessProvider for Named {
    fn host(&self) -> Option<&host::Policy> {
        self.host.as_ref()
    }
    fn gateway(&self) -> &Gateway {
        &self.gateway
    }
    fn permits(&self, actor: &str) -> bool {
        self.actors.iter().any(|a| a == actor)
    }
    fn launch(&self) -> Value {
        self.gateway.launch()
    }
}

#[derive(Default)]
pub(in crate::http) struct Registry {
    pub(super) legacy: Option<Gateway>,
    named: std::collections::BTreeMap<String, Box<dyn AccessProvider>>,
}
impl Registry {
    pub(in crate::http) fn load() -> anyhow::Result<Arc<Self>> {
        let legacy = std::env::var_os("OPS_AUDITED_TERMINAL");
        let extra = std::env::var_os("OPS_ACCESS_PROVIDERS");
        let read = |raw: std::ffi::OsString| {
            raw.into_string()
                .map_err(|_| anyhow::anyhow!("invalid provider config"))
        };
        let old = legacy.map(read).transpose()?;
        let new = extra.map(read).transpose()?;
        Ok(Arc::new(Self::parse(
            old.as_deref(),
            new.as_deref().unwrap_or("[]"),
        )?))
    }
    fn parse(legacy: Option<&str>, extra: &str) -> anyhow::Result<Self> {
        let mut registry = Self::default();
        if let Some(raw) = legacy {
            let g: Gateway = serde_json::from_str(raw)
                .map_err(|_| anyhow::anyhow!("invalid default provider"))?;
            #[cfg(unix)]
            if let Some(settings) = &g.sandbox {
                settings.validate()?;
            }
            g.validate()?;
            registry.legacy = Some(g);
        }
        let items: Vec<Named> =
            serde_json::from_str(extra).map_err(|_| anyhow::anyhow!("invalid provider list"))?;
        ensure!(items.len() <= 32, "too many providers");
        for p in items {
            p.gateway.validate()?;
            if let Some(host) = &p.host {
                host.validate()?;
                ensure!(
                    p.actors.len() == 1,
                    "host gateway requires one personal operator"
                );
            }
            ensure!(
                valid_id(&p.id)
                    && !matches!(
                        p.id.as_str(),
                        "default" | "agent" | "teleport" | "isolated" | "document"
                    )
                    && !p.gateway.isolated()
                    && !p.actors.is_empty()
                    && p.actors.iter().all(|s| valid_id(s))
                    && !registry.named.contains_key(&p.id)
                    && !registry
                        .all()
                        .any(|(_, a)| a.gateway().token == p.gateway.token
                            || a.gateway().origin == p.gateway.origin),
                "duplicate or invalid provider"
            );
            registry.named.insert(p.id.clone(), Box::new(p));
        }
        Ok(registry)
    }
    fn all(&self) -> impl Iterator<Item = (&str, &dyn AccessProvider)> {
        self.legacy
            .iter()
            .map(|g| ("default", g as &dyn AccessProvider))
            .chain(self.named.iter().map(|(k, v)| (k.as_str(), v.as_ref())))
    }
    pub(super) fn resolve(
        &self,
        route: Option<&str>,
        org: &str,
        dev: &str,
    ) -> Api<&dyn AccessProvider> {
        self.all()
            .find(|(id, p)| {
                *id == route.unwrap_or("default")
                    && p.gateway().org_id == org
                    && p.gateway().device_id == dev
            })
            .map(|(_, p)| p)
            .ok_or(Problem(409, "gateway_unavailable"))
    }
    pub(super) async fn catalog(&self, app: &App, u: &User) -> Api<Vec<Value>> {
        let mut list = vec![];
        for (id, p) in self.all() {
            let g = p.gateway();
            if g.org_id==u.org && p.permits(&u.user) &&
                sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM ops.devices WHERE org_id=$1 AND device_id=$2
                  AND ops.allowed(org_id,$3,'operator',group_id,device_id) AND ops.allowed(org_id,$3,'read',group_id,device_id))")
                    .bind(&u.org).bind(&g.device_id).bind(&u.user).fetch_one(&app.db).await? {
                let mut entry = json!({"id":id,"device_id":g.device_id,"isolated":g.isolated()});
                if let Some(policy) = p.host() {
                    entry["host_access"] = policy.snapshot();
                }
                list.push(entry);
            }
        }
        Ok(list)
    }
}
impl Gateway {
    fn validate(&self) -> anyhow::Result<()> {
        let url = reqwest::Url::parse(&self.origin)?;
        ensure!(
            url.scheme() == "https"
                && url.origin().ascii_serialization() == self.origin
                && valid_id(&self.org_id)
                && valid_id(&self.device_id)
                && self.token.len() >= 32
                && self.token.bytes().all(|x| x.is_ascii_graphic()),
            "invalid audited terminal configuration"
        );
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_route_only() {
        let g = json!({"org_id":"org","device_id":"dev","token":"t".repeat(32),"origin":"https://gateway.example"});
        let p = json!({"id":"east","actors":["op"],"gateway":g});
        let r = Registry::parse(None, &json!([p]).to_string()).unwrap();
        for args in [
            (None, "org", "dev"),
            (Some("east"), "b", "dev"),
            (Some("east"), "org", "d"),
        ] {
            assert!(r.resolve(args.0, args.1, args.2).is_err());
        }
        let Ok(a) = r.resolve(Some("east"), "org", "dev") else {
            panic!("expected configured route")
        };
        assert!(a.permits("op") && !a.permits("other"));
        assert_eq!(a.launch()["url"], "https://gateway.example/launch");
        assert!(Registry::parse(Some(&g.to_string()), &json!([p]).to_string()).is_err());
        assert!(Registry::parse(None, &json!([p, p]).to_string()).is_err());
        for (name, val) in [("id", json!("teleport")), ("actors", json!([]))] {
            let mut bad = p.clone();
            bad[name] = val;
            assert!(Registry::parse(None, &json!([bad]).to_string()).is_err());
        }
    }
}
