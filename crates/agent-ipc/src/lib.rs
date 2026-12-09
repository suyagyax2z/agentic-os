use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MAX_MESSAGE: usize = 1024 * 1024; // 1 MiB limit per message
pub const API_VERSIONS: &[&str] = &["v1"];
pub const DEFAULT_SOCKET: &str = "/tmp/agentd-user.sock"; // mock only

#[derive(Serialize, Deserialize, Debug)]
pub struct Call {
    pub method: String,
    #[serde(default)]
    pub parameters: Value,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Reply {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Reply {
    pub fn ok(parameters: Value) -> Self {
        Self {
            parameters: Some(parameters),
            error: None,
        }
    }
    pub fn err(name: &str) -> Self {
        Self {
            parameters: None,
            error: Some(name.to_string()),
        }
    }
}

pub fn ping_reply(caller_uid: u32) -> Reply {
    Reply::ok(json!({
        "daemon_version": "0.1.0-mock",
        "api_versions": API_VERSIONS,
        "caller_uid": caller_uid,
    }))
}

pub const ERR_INVALID: &str = "org.agenticos.agentd.v1.InvalidRequest";
pub const ERR_UNKNOWN_METHOD: &str = "org.agenticos.agentd.v1.MethodNotFound";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_reply_contains_expected_fields() {
        let reply = ping_reply(1000);

        assert!(reply.error.is_none());

        let parameters = reply.parameters.expect("Ping should return parameters");

        assert_eq!(parameters["daemon_version"], "0.1.0-mock");
        assert_eq!(parameters["api_versions"][0], "v1");
        assert_eq!(parameters["caller_uid"], 1000);
    }

    #[test]
    fn successful_reply_serializes_and_deserializes() {
        let reply = ping_reply(1000);

        let encoded = serde_json::to_string(&reply).expect("Reply should serialize");

        let decoded: Reply = serde_json::from_str(&encoded).expect("Reply should deserialize");

        let parameters = decoded.parameters.expect("Parameters should exist");

        assert_eq!(parameters["caller_uid"], 1000);
    }
}
