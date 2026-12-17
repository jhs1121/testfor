use ls_core::{CoreError, Result};
use serde_json::json;

pub fn initialize_response() -> serde_json::Value {
    json!({
        "protocolVersion":"2024-11-05",
        "capabilities":{"tools":{"listChanged":false}},
        "serverInfo":{"name":"lovelyspark-clone","version":"0.1.0"}
    })
}

pub fn list_tools() -> serde_json::Value {
    let mut tools = vec![
        json!({"name":"get_status","description":"Return clone status and operation coverage","inputSchema":{"type":"object","properties":{}}}),
        json!({"name":"list_operations","description":"List the LovelySpark operation registry and implementation status","inputSchema":{"type":"object","properties":{}}}),
    ];
    for op in ls_ops::operation_catalog() {
        let name = op["name"].as_str().unwrap_or_default();
        if op["implemented"].as_bool().unwrap_or(false) {
            tools.push(json!({
                "name":name,
                "description":format!("Invoke LovelySpark-compatible operation {name}"),
                "inputSchema":{"type":"object","additionalProperties":true}
            }));
        }
    }
    json!({"tools":tools})
}

fn status() -> serde_json::Value {
    let ops = ls_ops::operation_catalog();
    let total = ops.len();
    let implemented = ops.iter().filter(|x| x["implemented"].as_bool().unwrap_or(false)).count();
    json!({
        "name":"lovelyspark-clone",
        "operations_total":total,
        "operations_implemented":implemented,
        "operations_unimplemented":total-implemented,
        "analyzer_modules":ls_analyzers_count(),
        "note":"authentication, telemetry, revocation and update subsystems are intentionally excluded"
    })
}

fn ls_analyzers_count() -> usize {
    ls_ops::analyzer_count()
}

pub fn handle_message(message: &str) -> Result<serde_json::Value> {
    let req: serde_json::Value = serde_json::from_str(message).map_err(|e| CoreError::InvalidInput(e.to_string()))?;
    let id = req.get("id").cloned().unwrap_or(json!(null));
    let method = req["method"].as_str().unwrap_or("");
    let result = match method {
        "initialize" => initialize_response(),
        "tools/list" => list_tools(),
        "tools/call" => {
            let name = req["params"]["name"].as_str().unwrap_or("");
            let result = match name {
                "get_status" => status(),
                "list_operations" => json!({"operations":ls_ops::operation_catalog()}),
                other => {
                    let args = req["params"]["arguments"].clone();
                    ls_ops::invoke_operation(other, args)?
                }
            };
            let text = serde_json::to_string_pretty(&result).unwrap_or_else(|_| result.to_string());
            json!({"content":[{"type":"text","text":text}],"structuredContent":result})
        }
        "notifications/initialized" => return Ok(json!({"jsonrpc":"2.0","id":id,"result":{}})),
        other => return Err(CoreError::InvalidInput(format!("unsupported MCP method {other}"))),
    };
    Ok(json!({"jsonrpc":"2.0","id":id,"result":result}))
}
