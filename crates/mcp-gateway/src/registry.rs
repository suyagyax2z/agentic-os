//! Registry for MCP tools and their input schemas.

use std::collections::HashMap;

use serde_json::Value;

use crate::schema::SchemaValidator;

/// Information exposed when listing registered tools.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolInfo {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Errors that can occur during tool registration or validation.
#[derive(Debug, PartialEq, Eq)]
pub enum RegistryError {
    InvalidName,
    DuplicateTool(String),
    InvalidSchema(String),
    UnknownTool(String),
    InvalidArguments(Vec<String>),
}

struct RegisteredTool {
    info: ToolInfo,
    validator: SchemaValidator,
}

/// Stores registered tools and their compiled JSON Schema validators.
pub struct ToolRegistry {
    tools: HashMap<String, RegisteredTool>,
}

impl ToolRegistry {
    /// Create an empty tool registry.
    pub fn new() -> Self {
        Self {
            tools: HashMap::new(),
        }
    }

    /// Register a tool after validating and compiling its input schema.
    pub fn register(
        &mut self,
        name: impl Into<String>,
        description: impl Into<String>,
        input_schema: Value,
    ) -> Result<(), RegistryError> {
        let name = name.into();
        let description = description.into();

        if name.trim().is_empty() || name.len() > 128 {
            return Err(RegistryError::InvalidName);
        }

        if self.tools.contains_key(&name) {
            return Err(RegistryError::DuplicateTool(name));
        }

        if !input_schema.is_object() {
            return Err(RegistryError::InvalidSchema(
                "Tool input schema must be a JSON object.".to_string(),
            ));
        }

        let validator =
            SchemaValidator::new(&input_schema).map_err(RegistryError::InvalidSchema)?;

        let info = ToolInfo {
            name: name.clone(),
            description,
            input_schema,
        };

        self.tools.insert(name, RegisteredTool { info, validator });

        Ok(())
    }

    /// Return information about all registered tools, sorted by name.
    pub fn list(&self) -> Vec<ToolInfo> {
        let mut tools: Vec<ToolInfo> = self.tools.values().map(|tool| tool.info.clone()).collect();

        tools.sort_by(|a, b| a.name.cmp(&b.name));
        tools
    }

    /// Check whether a tool is registered.
    pub fn contains(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }

    /// Validate arguments for a registered tool.
    pub fn validate_arguments(&self, name: &str, arguments: &Value) -> Result<(), RegistryError> {
        let tool = self
            .tools
            .get(name)
            .ok_or_else(|| RegistryError::UnknownTool(name.to_string()))?;

        tool.validator
            .validate(arguments)
            .map_err(RegistryError::InvalidArguments)
    }

    /// Return the number of registered tools.
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// Check whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn city_schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "city": { "type": "string" }
            },
            "required": ["city"],
            "additionalProperties": false
        })
    }

    #[test]
    fn registers_valid_tool() {
        let mut registry = ToolRegistry::new();

        let result = registry.register("weather", "Get weather information.", city_schema());

        assert!(result.is_ok());
        assert!(registry.contains("weather"));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn rejects_empty_tool_name() {
        let mut registry = ToolRegistry::new();

        let result = registry.register("", "Description", city_schema());

        assert_eq!(result, Err(RegistryError::InvalidName));
    }

    #[test]
    fn rejects_duplicate_tool_names() {
        let mut registry = ToolRegistry::new();

        registry
            .register("weather", "First tool", city_schema())
            .unwrap();

        let result = registry.register("weather", "Second tool", city_schema());

        assert_eq!(
            result,
            Err(RegistryError::DuplicateTool("weather".to_string()))
        );
    }

    #[test]
    fn rejects_non_object_schema() {
        let mut registry = ToolRegistry::new();

        let result = registry.register(
            "weather",
            "Get weather information.",
            json!("not an object"),
        );

        assert!(matches!(result, Err(RegistryError::InvalidSchema(_))));
    }

    #[test]
    fn rejects_invalid_json_schema() {
        let mut registry = ToolRegistry::new();

        let result = registry.register(
            "weather",
            "Get weather information.",
            json!({ "type": "invalid-type" }),
        );

        assert!(matches!(result, Err(RegistryError::InvalidSchema(_))));
        assert!(registry.is_empty());
    }

    #[test]
    fn validates_registered_tool_arguments() {
        let mut registry = ToolRegistry::new();

        registry
            .register("weather", "Get weather information.", city_schema())
            .unwrap();

        let arguments = json!({ "city": "Kathmandu" });

        assert!(registry.validate_arguments("weather", &arguments).is_ok());
    }

    #[test]
    fn rejects_invalid_tool_arguments() {
        let mut registry = ToolRegistry::new();

        registry
            .register("weather", "Get weather information.", city_schema())
            .unwrap();

        let arguments = json!({ "city": 123 });

        assert!(matches!(
            registry.validate_arguments("weather", &arguments),
            Err(RegistryError::InvalidArguments(_))
        ));
    }

    #[test]
    fn rejects_unknown_tool() {
        let registry = ToolRegistry::new();

        assert_eq!(
            registry.validate_arguments("unknown", &json!({})),
            Err(RegistryError::UnknownTool("unknown".to_string()))
        );
    }

    #[test]
    fn lists_registered_tools_in_sorted_order() {
        let mut registry = ToolRegistry::new();

        registry
            .register("weather", "Weather tool", city_schema())
            .unwrap();

        registry
            .register("calendar", "Calendar tool", city_schema())
            .unwrap();

        let tools = registry.list();

        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].name, "calendar");
        assert_eq!(tools[1].name, "weather");
    }
}
