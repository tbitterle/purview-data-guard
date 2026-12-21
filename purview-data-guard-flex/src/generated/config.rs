use serde::Deserialize;
#[derive(Deserialize, Clone, Debug)]
pub struct AssetMappings0Config {
    #[serde(alias = "qualifiedName")]
    pub qualified_name: String,
    #[serde(alias = "tool")]
    pub tool: String,
    #[serde(alias = "typeName")]
    pub type_name: String,
}
#[derive(Deserialize, Clone, Debug)]
pub struct MaskRules0Config {
    #[serde(alias = "action")]
    pub action: String,
    #[serde(alias = "classification")]
    pub classification: String,
}
#[derive(Deserialize, Clone, Debug)]
pub struct StaticClassifications0Config {
    #[serde(alias = "classification")]
    pub classification: String,
    #[serde(alias = "field")]
    pub field: String,
    #[serde(alias = "tool")]
    pub tool: String,
}
#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(alias = "agentBlueprintId")]
    pub agent_blueprint_id: Option<String>,
    #[serde(alias = "agentInstanceId")]
    pub agent_instance_id: Option<String>,
    #[serde(alias = "assetMappings")]
    pub asset_mappings: Option<Vec<AssetMappings0Config>>,
    #[serde(alias = "auditWithoutScope")]
    pub audit_without_scope: Option<bool>,
    #[serde(alias = "blockMessage")]
    pub block_message: Option<String>,
    #[serde(alias = "cacheStore")]
    pub cache_store: Option<String>,
    #[serde(alias = "classificationCacheTtlSeconds")]
    pub classification_cache_ttl_seconds: Option<i64>,
    #[serde(alias = "classificationSource")]
    pub classification_source: Option<String>,
    #[serde(alias = "clientId")]
    pub client_id: String,
    #[serde(alias = "clientSecret")]
    pub client_secret: String,
    #[serde(alias = "defaultClassifiedAction")]
    pub default_classified_action: Option<String>,
    #[serde(alias = "exemptClientIds")]
    pub exempt_client_ids: Option<Vec<String>>,
    #[serde(alias = "failureMode")]
    pub failure_mode: Option<String>,
    #[serde(alias = "fallbackUserId")]
    pub fallback_user_id: Option<String>,
    #[serde(alias = "forceJsonResponses")]
    pub force_json_responses: Option<bool>,
    #[serde(alias = "graphApiVersion")]
    pub graph_api_version: Option<String>,
    #[serde(
        alias = "graphService",
        default,
        deserialize_with = "pdk::serde::deserialize_service_opt"
    )]
    pub graph_service: Option<pdk::hl::Service>,
    #[serde(alias = "hashKey")]
    pub hash_key: Option<String>,
    #[serde(alias = "inspectRequests")]
    pub inspect_requests: Option<bool>,
    #[serde(alias = "inspectResponses")]
    pub inspect_responses: Option<bool>,
    #[serde(alias = "maskRules")]
    pub mask_rules: Option<Vec<MaskRules0Config>>,
    #[serde(alias = "maxBufferBytes")]
    pub max_buffer_bytes: Option<i64>,
    #[serde(alias = "maxInspectBytes")]
    pub max_inspect_bytes: Option<i64>,
    #[serde(alias = "mcpBlockStyle")]
    pub mcp_block_style: Option<String>,
    #[serde(alias = "mode")]
    pub mode: Option<String>,
    #[serde(alias = "oversizeContent")]
    pub oversize_content: Option<String>,
    #[serde(alias = "protectedAppId")]
    pub protected_app_id: String,
    #[serde(alias = "protectedAppName")]
    pub protected_app_name: Option<String>,
    #[serde(alias = "protectedAppVersion")]
    pub protected_app_version: Option<String>,
    #[serde(alias = "protocol")]
    pub protocol: Option<String>,
    #[serde(alias = "purviewApiVersion")]
    pub purview_api_version: Option<String>,
    #[serde(
        alias = "purviewService",
        default,
        deserialize_with = "pdk::serde::deserialize_service_opt"
    )]
    pub purview_service: Option<pdk::hl::Service>,
    #[serde(alias = "scopeCacheTtlSeconds")]
    pub scope_cache_ttl_seconds: Option<i64>,
    #[serde(alias = "staticClassifications")]
    pub static_classifications: Option<Vec<StaticClassifications0Config>>,
    #[serde(alias = "tenantId")]
    pub tenant_id: String,
    #[serde(alias = "timeoutMs")]
    pub timeout_ms: Option<i64>,
    #[serde(
        alias = "tokenService",
        default,
        deserialize_with = "pdk::serde::deserialize_service_opt"
    )]
    pub token_service: Option<pdk::hl::Service>,
    #[serde(alias = "uninspectableResponses")]
    pub uninspectable_responses: Option<String>,
    #[serde(alias = "unmappedFields")]
    pub unmapped_fields: Option<String>,
    #[serde(alias = "unstructuredText")]
    pub unstructured_text: Option<String>,
    #[serde(alias = "userIdClaim")]
    pub user_id_claim: Option<String>,
}
#[pdk::hl::entrypoint_flex]
fn init(abi: &dyn pdk::flex_abi::api::FlexAbi) -> Result<(), anyhow::Error> {
    let config: Config = serde_json::from_slice(abi.get_configuration()).map_err(|err| {
        anyhow::anyhow!(
            "Failed to parse configuration (value withheld). Cause: {:?} at line {} column {}",
            err.classify(),
            err.line(),
            err.column()
        )
    })?;
    if config.graph_service.is_some() {
        let service = config.graph_service.unwrap();
        abi.service_create(service)?;
    }
    if config.purview_service.is_some() {
        let service = config.purview_service.unwrap();
        abi.service_create(service)?;
    }
    if config.token_service.is_some() {
        let service = config.token_service.unwrap();
        abi.service_create(service)?;
    }
    abi.setup()?;
    Ok(())
}
