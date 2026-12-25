//! `FastWafProxyConfig`: replicas, resources and Service type of a Gateway's proxies.
//!
//! The settings of the controller come first. A `FastWafProxyConfig` named by the GatewayClass
//! replaces them for every Gateway of the class, and may lower the platform's maxima
//! ([`ProxyMaxima`]). One named by `spec.infrastructure.parametersRef` of a Gateway replaces them
//! for that Gateway and cannot leave the maxima. A reference that cannot be followed or a value
//! that is not valid gives `Accepted=False`, reason `InvalidParameters`, on the object that holds
//! the reference; the data planes behind it stay as they are until it is fixed.

use k8s_openapi::api::core::v1::ResourceRequirements;
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use serde::Deserialize;

use crate::DataPlaneTemplate;
use crate::model::{ClassView, FASTWAF_GROUP, GatewayView, ParametersRef, ProxyConfigView};
use crate::plan::{GwWorld, NsName};
use crate::tenancy::ProxyMaxima;

/// The kind a `parametersRef` may name.
pub const PROXY_CONFIG_KIND: &str = "FastWafProxyConfig";
/// Service types of the data plane.
pub const SERVICE_TYPES: [&str; 2] = ["LoadBalancer", "ClusterIP"];

/// `spec` of a `FastWafProxyConfig`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Spec {
    replicas: Option<i32>,
    resources: Option<Resources>,
    service: Option<ServiceSpec>,
    maxima: Option<Maxima>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Resources {
    #[serde(default)]
    requests: Amounts,
    #[serde(default)]
    limits: Amounts,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Amounts {
    cpu: Option<Quantity>,
    memory: Option<Quantity>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServiceSpec {
    #[serde(rename = "type")]
    type_: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Maxima {
    replicas: Option<i32>,
    cpu: Option<Quantity>,
    memory: Option<Quantity>,
    service_types: Option<Vec<String>>,
}

/// A quantity in thousandths of its unit, rounded up; `None` when it is not a valid quantity
/// that is 0 or more.
pub(crate) fn milli(q: &str) -> Option<u128> {
    let split = q
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(q.len());
    let (number, suffix) = q.split_at(split);
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    if (whole.is_empty() && fraction.is_empty())
        || whole.len() > 18
        || fraction.len() > 9
        || fraction.contains('.')
    {
        return None;
    }
    let (times, over): (u128, u128) = match suffix {
        "n" => (1, 1_000_000_000),
        "u" => (1, 1_000_000),
        "m" => (1, 1_000),
        "" => (1, 1),
        "k" => (1_000, 1),
        "M" => (1_000_000, 1),
        "G" => (1_000_000_000, 1),
        "T" => (1_000_000_000_000, 1),
        "P" => (1_000_000_000_000_000, 1),
        "Ki" => (1 << 10, 1),
        "Mi" => (1 << 20, 1),
        "Gi" => (1 << 30, 1),
        "Ti" => (1 << 40, 1),
        "Pi" => (1 << 50, 1),
        exponent => {
            let e: i32 = exponent.strip_prefix(['e', 'E'])?.parse().ok()?;
            match u32::try_from(e) {
                Ok(e) if e <= 15 => (10_u128.pow(e), 1),
                Err(_) if e >= -9 => (1, 10_u128.pow(e.unsigned_abs())),
                _ => return None,
            }
        }
    };
    let scale = 10_u128.pow(u32::try_from(fraction.len()).ok()?);
    let digits: u128 = format!("{whole}{fraction}").parse().ok()?;
    Some((digits * times * 1_000).div_ceil(scale * over))
}

/// The settings of one level, checked against the maxima above it, on top of `base`.
fn apply(
    config: &ProxyConfigView,
    base: &DataPlaneTemplate,
    maxima: &ProxyMaxima,
) -> Result<(DataPlaneTemplate, Spec), String> {
    let spec: Spec = if config.spec.is_null() {
        Spec::default()
    } else {
        serde_json::from_value(config.spec.clone()).map_err(|e| format!("spec: {e}"))?
    };
    let mut out = base.clone();
    if let Some(n) = spec.replicas {
        if n < 1 {
            return Err("spec.replicas must be at least 1".into());
        }
        if n > maxima.replicas {
            return Err(format!(
                "spec.replicas {n} is above the maximum {}",
                maxima.replicas
            ));
        }
        out.replicas = n;
    }
    if let Some(t) = spec.service.as_ref().and_then(|s| s.type_.as_ref()) {
        if !SERVICE_TYPES.contains(&t.as_str()) {
            return Err(format!(
                "spec.service.type {t:?} is not one of {}",
                SERVICE_TYPES.join(", ")
            ));
        }
        if *t != base.service_type && !maxima.service_types.contains(t) {
            return Err(format!("spec.service.type {t} is not allowed"));
        }
        out.service_type = t.clone();
    }
    if let Some(r) = &spec.resources {
        out.resources = Some(resources(base.resources.as_ref(), r, maxima)?);
    }
    Ok((out, spec))
}

fn resources(
    base: Option<&ResourceRequirements>,
    set: &Resources,
    maxima: &ProxyMaxima,
) -> Result<ResourceRequirements, String> {
    let mut out = base.cloned().unwrap_or_default();
    for (list, amounts) in [
        (&mut out.requests, &set.requests),
        (&mut out.limits, &set.limits),
    ] {
        for (name, q) in [("cpu", &amounts.cpu), ("memory", &amounts.memory)] {
            if let Some(q) = q {
                list.get_or_insert_default()
                    .insert(name.to_owned(), q.clone());
            }
        }
    }
    for (name, max) in [("cpu", &maxima.cpu), ("memory", &maxima.memory)] {
        let read = |list: &Option<std::collections::BTreeMap<String, Quantity>>, field: &str| {
            list.as_ref()
                .and_then(|l| l.get(name))
                .map(|q| {
                    milli(&q.0)
                        .map(|v| (v, q.0.clone()))
                        .ok_or_else(|| format!("resources.{field}.{name}: {:?} is not valid", q.0))
                })
                .transpose()
        };
        let request = read(&out.requests, "requests")?;
        let limit = read(&out.limits, "limits")?;
        if let (Some((r, _)), Some((l, _))) = (&request, &limit)
            && r > l
        {
            return Err(format!("resources.requests.{name} is above the limit"));
        }
        let Some(max) = max.as_ref().filter(|m| !m.is_empty()) else {
            continue;
        };
        let bound = milli(max).ok_or_else(|| format!("maximum {name} {max:?} is not valid"))?;
        match limit {
            None => {
                return Err(format!(
                    "resources.limits.{name} is required, because it has the maximum {max}"
                ));
            }
            Some((l, shown)) if l > bound => {
                return Err(format!(
                    "resources.limits.{name} {shown} is above the maximum {max}"
                ));
            }
            Some(_) => {}
        }
    }
    Ok(out)
}

/// `platform` lowered by the `maxima` of a class: a class never raises one.
fn lowered(
    platform: &ProxyMaxima,
    m: &Maxima,
    template: &DataPlaneTemplate,
) -> Result<ProxyMaxima, String> {
    let mut out = platform.clone();
    if let Some(n) = m.replicas {
        if n < 1 {
            return Err("spec.maxima.replicas must be at least 1".into());
        }
        out.replicas = out.replicas.min(n);
    }
    for (name, own, field) in [
        ("cpu", &m.cpu, &mut out.cpu),
        ("memory", &m.memory, &mut out.memory),
    ] {
        let Some(own) = own else { continue };
        let value =
            milli(&own.0).ok_or_else(|| format!("spec.maxima.{name}: {:?} is not valid", own.0))?;
        let lower = field
            .as_deref()
            .and_then(milli)
            .is_none_or(|platform| value < platform);
        if lower {
            *field = Some(own.0.clone());
        }
    }
    if let Some(types) = &m.service_types {
        if let Some(t) = types.iter().find(|t| !SERVICE_TYPES.contains(&t.as_str())) {
            return Err(format!("spec.maxima.serviceTypes: {t:?} is not known"));
        }
        out.service_types
            .retain(|t| types.contains(t) || *t == template.service_type);
    }
    Ok(out)
}

fn follow<'w>(
    world: &'w GwWorld,
    r: &ParametersRef,
    namespace: &str,
) -> Result<&'w ProxyConfigView, String> {
    if r.group != FASTWAF_GROUP || r.kind != PROXY_CONFIG_KIND {
        return Err(format!(
            "parametersRef names {}/{}; only {FASTWAF_GROUP}/{PROXY_CONFIG_KIND} is supported",
            r.group, r.kind
        ));
    }
    let key = NsName::new(namespace, r.name.clone());
    world
        .proxy_configs
        .get(&key)
        .ok_or_else(|| format!("{PROXY_CONFIG_KIND} {key} not found"))
}

/// The data plane settings and maxima of the Gateways of `class`, or why its `parametersRef`
/// is not valid.
pub(crate) fn class_template(
    world: &GwWorld,
    class: &ClassView,
) -> Result<(DataPlaneTemplate, ProxyMaxima), String> {
    let base = &world.dataplane;
    let platform = &base.tenancy.proxy_maxima;
    let Some(r) = &class.parameters else {
        return Ok((base.clone(), platform.clone()));
    };
    let namespace = r.namespace.as_deref().ok_or_else(|| {
        format!("parametersRef needs a namespace: {PROXY_CONFIG_KIND} is namespaced")
    })?;
    let config = follow(world, r, namespace)?;
    let at = |e: String| format!("{PROXY_CONFIG_KIND} {}: {e}", config.meta.key);
    let (template, spec) = apply(config, base, platform).map_err(at)?;
    let maxima = lowered(
        platform,
        spec.maxima.as_ref().unwrap_or(&Maxima::default()),
        &template,
    )
    .map_err(at)?;
    Ok((template, maxima))
}

/// The data plane settings of `gw`, or why its own `parametersRef` is not valid. The class must
/// have been accepted.
pub(crate) fn gateway_template(
    world: &GwWorld,
    gw: &GatewayView,
) -> Result<DataPlaneTemplate, String> {
    let class = world
        .classes
        .get(&gw.class)
        .ok_or_else(|| format!("GatewayClass {} not found", gw.class))?;
    let (template, maxima) = class_template(world, class)?;
    let Some(r) = &gw.parameters else {
        return Ok(template);
    };
    let config = follow(world, r, &gw.meta.key.namespace)?;
    let at = |e: String| format!("{PROXY_CONFIG_KIND} {}: {e}", config.meta.key);
    let (out, spec) = apply(config, &template, &maxima).map_err(at)?;
    if spec.maxima.is_some() {
        return Err(at(
            "spec.maxima may only be set by the configuration a GatewayClass names".into(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantities_compare_across_suffixes() {
        for (q, want) in [
            ("1", Some(1_000)),
            ("250m", Some(250)),
            ("0.5", Some(500)),
            ("1.5Gi", Some(1_610_612_736_000)),
            ("1k", Some(1_000_000)),
            ("1e3", Some(1_000_000)),
            ("1500u", Some(2)),
            ("1E-3", Some(1)),
            ("", None),
            ("-1", None),
            ("1.2.3", None),
            ("1Zi", None),
            ("m", None),
            ("99999999999999999999", None),
        ] {
            assert_eq!(milli(q), want, "{q}");
        }
    }
}
