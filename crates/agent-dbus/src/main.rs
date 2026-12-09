use std::future::pending;

use anyhow::{Context, Result};
use zbus::{Connection, connection, fdo::DBusProxy, interface, message::Header, names::BusName};

// Manager interface for the Agentic OS D-Bus service.
struct Manager {
    daemon_uid: u32,
}

impl Manager {
    // Checks whether the caller belongs to the daemon's Unix user.
    fn authorize_uid(caller_uid: u32, daemon_uid: u32) -> zbus::fdo::Result<()> {
        if caller_uid == daemon_uid {
            Ok(())
        } else {
            Err(zbus::fdo::Error::AccessDenied(
                "Caller UID does not match daemon UID".to_string(),
            ))
        }
    }

    // Obtains the caller's UID from the D-Bus message sender.
    async fn authorize(
        &self,
        header: Header<'_>,
        connection: &Connection,
    ) -> zbus::fdo::Result<()> {
        let sender = header.sender().ok_or_else(|| {
            zbus::fdo::Error::AccessDenied("Missing D-Bus message sender".to_string())
        })?;

        let sender: BusName<'_> = sender.as_str().try_into().map_err(|_| {
            zbus::fdo::Error::AccessDenied("Invalid D-Bus message sender".to_string())
        })?;

        let dbus = DBusProxy::new(connection).await.map_err(|_| {
            zbus::fdo::Error::AccessDenied("Unable to verify caller credentials".to_string())
        })?;

        let caller_uid = dbus.get_connection_unix_user(sender).await.map_err(|_| {
            zbus::fdo::Error::AccessDenied("Unable to obtain caller UID".to_string())
        })?;

        Self::authorize_uid(caller_uid, self.daemon_uid)
    }
}

#[interface(name = "org.agenticos.Agentd1.Manager")]
impl Manager {
    async fn ping(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> zbus::fdo::Result<String> {
        self.authorize(header, connection).await?;

        Ok("0.1.0-mock".to_string())
    }

    async fn api_versions(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> zbus::fdo::Result<Vec<String>> {
        self.authorize(header, connection).await?;

        Ok(vec!["v1".to_string()])
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Create a temporary connection to determine the daemon's UID
    // using credentials reported by the D-Bus daemon.
    let identity_connection = connection::Builder::session().build().await?;

    let dbus = DBusProxy::new(&identity_connection).await?;

    let own_name = identity_connection
        .unique_name()
        .context("D-Bus connection has no unique name")?;

    let own_name: BusName<'_> = own_name.as_str().try_into()?;

    let daemon_uid = dbus.get_connection_unix_user(own_name).await?;

    drop(dbus);
    drop(identity_connection);

    // Register the authorized Manager interface.
    let manager = Manager { daemon_uid };

    let _connection = connection::Builder::session()
        .name("org.agenticos.Agentd1")
        .serve_at("/org/agenticos/Agentd1", manager)
        .build()
        .await?;

    eprintln!("Agentic OS D-Bus service is running.");
    eprintln!("Bus name: org.agenticos.Agentd1");
    eprintln!("Object path: /org/agenticos/Agentd1");
    eprintln!("Authorized daemon UID: {daemon_uid}");

    pending::<()>().await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_matching_uid() {
        assert!(Manager::authorize_uid(1000, 1000).is_ok());
    }

    #[test]
    fn rejects_different_uid() {
        let result = Manager::authorize_uid(1001, 1000);

        assert!(matches!(result, Err(zbus::fdo::Error::AccessDenied(_))));
    }
}
