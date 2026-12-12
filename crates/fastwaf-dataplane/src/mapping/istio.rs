//! Istio mapping: the gRPC initial metadata the generated EnvoyFilter sets on the ext_proc
//! stream (contract §7.6). The value comes from the gateway's filter configuration, not from the
//! client request.

use fastwaf_core::{BindingKey, GatewayKind};

use super::{GatewayAdapter, MappingError, MappingInput, parse_ns_name};

/// gRPC initial metadata key carrying `<ns>/<name>` of the EnvoyFilter.
pub const BINDING_METADATA_KEY: &str = "x-fastwaf-binding";

/// Istio adapter.
#[derive(Clone, Copy, Debug, Default)]
pub struct IstioAdapter;

impl GatewayAdapter for IstioAdapter {
    fn kind(&self) -> GatewayKind {
        GatewayKind::Istio
    }

    fn binding_candidates(
        &self,
        input: &MappingInput<'_>,
    ) -> Result<Vec<BindingKey>, MappingError> {
        let MappingInput::ExtProc(ctx) = input else {
            return Ok(Vec::new());
        };
        let mut values = ctx.grpc_metadata.get_all(BINDING_METADATA_KEY).iter();
        let Some(first) = values.next() else {
            return Ok(Vec::new());
        };
        if values.next().is_some() {
            return Err(MappingError::Ambiguous);
        }
        let text = first
            .to_str()
            .map_err(|_| MappingError::Reference("binding metadata is not ASCII"))?;
        let (namespace, name) = parse_ns_name(text)?;
        Ok(vec![BindingKey::Glue { namespace, name }])
    }
}
