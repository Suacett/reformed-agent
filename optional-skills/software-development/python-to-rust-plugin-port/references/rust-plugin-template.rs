// SPDX-License-Identifier: MIT
// Replace the example names and behaviour with the ported Python plugin.

use std::sync::Arc;

use hermes_agent::plugins::{Plugin, PluginContext, PluginManager, PluginMeta};
use hermes_core::{AgentError, JsonSchema, ToolError, ToolHandler, ToolSchema};
use serde_json::Value;

pub struct ExamplePlugin;

pub struct ExampleTool;

#[async_trait::async_trait]
impl Plugin for ExamplePlugin {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            name: "example".to_string(),
            version: "1.0.0".to_string(),
            description: "Example ported plugin".to_string(),
            author: None,
        }
    }

    async fn initialize(&self) -> Result<(), AgentError> {
        Ok(())
    }

    async fn shutdown(&self) -> Result<(), AgentError> {
        Ok(())
    }

    fn register(&self, ctx: &mut PluginContext) {
        let tool = Arc::new(ExampleTool);
        ctx.register_tool(tool.schema(), tool);
    }
}

#[async_trait::async_trait]
impl ToolHandler for ExampleTool {
    async fn execute(&self, params: Value) -> Result<String, ToolError> {
        let text = params
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::InvalidParams("text must be a string".to_string()))?;
        Ok(format!("echo: {text}"))
    }

    fn schema(&self) -> ToolSchema {
        ToolSchema::new(
            "example_echo",
            "Return the supplied text with an echo prefix",
            JsonSchema::new("object"),
        )
    }
}

pub fn example_plugin_manager() -> PluginManager {
    let mut manager = PluginManager::new();
    manager.register(Arc::new(ExamplePlugin));
    manager
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn registration_and_tool_contract_are_verified() {
        let manager = example_plugin_manager();
        manager.initialize_all().await.unwrap();

        assert_eq!(manager.list_plugins()[0].name, "example");
        let tools = manager.get_plugin_tools();
        assert_eq!(tools.len(), 1);
        let (schema, handler) = &tools[0];
        assert_eq!(schema.name, "example_echo");

        let result = handler
            .execute(serde_json::json!({"text": "hello"}))
            .await
            .unwrap();
        assert_eq!(result, "echo: hello");

        let error = handler.execute(serde_json::json!({})).await.unwrap_err();
        assert!(matches!(error, ToolError::InvalidParams(_)));
        manager.shutdown_all().await.unwrap();
    }
}
