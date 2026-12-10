//! JSON Schema validation for MCP tool arguments.

use serde_json::Value;

/// A compiled JSON Schema validator.
///
/// The schema is compiled once and can then validate
/// multiple tool argument objects.
pub struct SchemaValidator {
    validator: jsonschema::Validator,
}

impl SchemaValidator {
    /// Compile a JSON Schema.
    ///
    /// Invalid schemas are rejected during registration,
    /// before a tool can be made available.
    pub fn new(schema: &Value) -> Result<Self, String> {
        let validator = jsonschema::validator_for(schema).map_err(|error| error.to_string())?;

        Ok(Self { validator })
    }

    /// Check whether arguments satisfy the schema.
    pub fn is_valid(&self, arguments: &Value) -> bool {
        self.validator.is_valid(arguments)
    }

    /// Validate arguments and return readable validation errors.
    pub fn validate(&self, arguments: &Value) -> Result<(), Vec<String>> {
        let errors: Vec<String> = self
            .validator
            .iter_errors(arguments)
            .map(|error| error.to_string())
            .collect();

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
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
                "city": {
                    "type": "string"
                }
            },
            "required": ["city"],
            "additionalProperties": false
        })
    }

    #[test]
    fn accepts_valid_arguments() {
        let validator = SchemaValidator::new(&city_schema()).unwrap();

        let arguments = json!({
            "city": "Kathmandu"
        });

        assert!(validator.is_valid(&arguments));
        assert!(validator.validate(&arguments).is_ok());
    }

    #[test]
    fn rejects_missing_required_property() {
        let validator = SchemaValidator::new(&city_schema()).unwrap();

        let arguments = json!({});

        assert!(!validator.is_valid(&arguments));
        assert!(validator.validate(&arguments).is_err());
    }

    #[test]
    fn rejects_incorrect_property_type() {
        let validator = SchemaValidator::new(&city_schema()).unwrap();

        let arguments = json!({
            "city": 123
        });

        assert!(!validator.is_valid(&arguments));
        assert!(validator.validate(&arguments).is_err());
    }

    #[test]
    fn rejects_unexpected_properties() {
        let validator = SchemaValidator::new(&city_schema()).unwrap();

        let arguments = json!({
            "city": "Kathmandu",
            "admin": true
        });

        assert!(!validator.is_valid(&arguments));
        assert!(validator.validate(&arguments).is_err());
    }

    #[test]
    fn rejects_invalid_schema() {
        let invalid_schema = json!({
            "type": "not-a-valid-json-schema-type"
        });

        assert!(SchemaValidator::new(&invalid_schema).is_err());
    }
}
