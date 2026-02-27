#![allow(missing_docs)]
use std::{
    sync::{Arc, LazyLock, RwLock},
    time::Duration,
};

use base64::prelude::{BASE64_URL_SAFE, Engine as _};
use google_cloud_auth::credentials::{
    self, AccessTokenCredentials, external_account, impersonated, service_account, user_account,
};
use http::{Uri, uri::PathAndQuery};
use hyper::header::AUTHORIZATION;
use snafu::Snafu;
use tokio::sync::watch;
use vector_lib::{configurable::configurable_component, sensitive_string::SensitiveString};

const TOKEN_ERROR_RETRY_SECS: u64 = 2;

#[cfg(test)]
const TOKEN_REFRESH_INTERVAL_SECS: u64 = 1;
#[cfg(not(test))]
const TOKEN_REFRESH_INTERVAL_SECS: u64 = 3000;

pub const PUBSUB_URL: &str = "https://pubsub.googleapis.com";

pub static PUBSUB_ADDRESS: LazyLock<String> = LazyLock::new(|| {
    std::env::var("EMULATOR_ADDRESS").unwrap_or_else(|_| "http://localhost:8681".into())
});

#[derive(Clone, Copy, Debug)]
pub enum Scope {
    CloudPlatform,
    Compute,
    DevStorageReadWrite,
    LoggingWrite,
    MalachiteIngestion,
    MonitoringWrite,
    PubSub,
}

impl Scope {
    fn as_scope(self) -> &'static str {
        match self {
            Self::CloudPlatform => "https://www.googleapis.com/auth/cloud-platform",
            Self::Compute => "https://www.googleapis.com/auth/compute",
            Self::DevStorageReadWrite => "https://www.googleapis.com/auth/devstorage.read_write",
            Self::LoggingWrite => "https://www.googleapis.com/auth/logging.write",
            Self::MalachiteIngestion => "https://www.googleapis.com/auth/malachite-ingestion",
            Self::MonitoringWrite => "https://www.googleapis.com/auth/monitoring.write",
            Self::PubSub => "https://www.googleapis.com/auth/pubsub",
        }
    }
}

#[derive(Debug, Snafu)]
#[snafu(visibility(pub))]
pub enum GcpError {
    #[snafu(display("This requires one of api_key or credentials_path to be defined"))]
    MissingAuth,
    #[snafu(display("Invalid GCP credentials: {message}"))]
    InvalidCredentials { message: String },
    #[snafu(display("Invalid GCP credential type: {credential_type}"))]
    InvalidCredentialType { credential_type: String },
    #[snafu(display("Failed to read GCP credentials file: {source}"))]
    ReadCredentials { source: std::io::Error },
    #[snafu(display("Failed to parse GCP credentials JSON: {source}"))]
    ParseCredentials { source: serde_json::Error },
    #[snafu(display("Invalid GCP API key: {source}"))]
    InvalidApiKey { source: base64::DecodeError },
    #[snafu(display("Healthcheck endpoint forbidden"))]
    HealthcheckForbidden,
    #[snafu(display("Failed to get OAuth token: {message}"))]
    GetToken { message: String },
    #[snafu(display("Failed to get implicit GCP token: {message}"))]
    GetImplicitToken { message: String },
}

/// Configuration of the authentication strategy for interacting with GCP services.
// TODO: We're duplicating the "either this or that" verbiage for each field because this struct gets flattened into the
// component config types, which means all that's carried over are the fields, not the type itself.
//
// Seems like we really really have it as a nested field -- i.e. `auth.api_key` -- which is a closer fit to how we do
// similar things in configuration (TLS, framing, decoding, etc.). Doing so would let us embed the type itself, and
// hoist up the common documentation bits to the docs for the type rather than the fields.
#[configurable_component]
#[derive(Clone, Debug, Default)]
pub struct GcpAuthConfig {
    /// An [API key][gcp_api_key].
    ///
    /// Either an API key or a path to a credentials JSON file can be specified.
    ///
    /// If both are unset, the `GOOGLE_APPLICATION_CREDENTIALS` environment variable is checked for a filename. If no
    /// filename is named, an attempt is made to fetch an instance service account for the compute instance the program is
    /// running on. If this is not on a GCE instance, then you must define it with an API key or credentials JSON file.
    ///
    /// [gcp_api_key]: https://cloud.google.com/docs/authentication/api-keys
    pub api_key: Option<SensitiveString>,

    /// Path to a Google Cloud credentials JSON file.
    ///
    /// Supported credential types include `service_account`, `external_account`
    /// (Workload Identity Federation), `impersonated_service_account`, and
    /// `authorized_user`.
    ///
    /// Either an API key or a path to a credentials JSON file can be specified.
    ///
    /// If both are unset, the `GOOGLE_APPLICATION_CREDENTIALS` environment variable is checked for a filename. If no
    /// filename is named, an attempt is made to fetch an instance service account for the compute instance the program is
    /// running on. If this is not on a GCE instance, then you must define it with an API key or credentials JSON file.
    pub credentials_path: Option<String>,

    /// Skip all authentication handling. For use with integration tests only.
    #[serde(default, skip_serializing)]
    #[configurable(metadata(docs::hidden))]
    pub skip_authentication: bool,
}

impl GcpAuthConfig {
    pub async fn build(&self, scope: Scope) -> crate::Result<GcpAuthenticator> {
        Ok(if self.skip_authentication {
            GcpAuthenticator::None
        } else {
            let gap = std::env::var("GOOGLE_APPLICATION_CREDENTIALS").ok();
            let creds_path = self.credentials_path.as_ref().or(gap.as_ref());
            match (&creds_path, &self.api_key) {
                (Some(path), _) => GcpAuthenticator::from_file(path, scope).await?,
                (None, Some(api_key)) => GcpAuthenticator::from_api_key(api_key.inner())?,
                (None, None) => GcpAuthenticator::new_implicit(scope).await?,
            }
        })
    }
}

#[derive(Clone)]
pub enum GcpAuthenticator {
    Credentials(Arc<InnerCreds>),
    ApiKey(Box<str>),
    None,
}

impl std::fmt::Debug for GcpAuthenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Credentials(_) => formatter.write_str("Credentials(..)"),
            Self::ApiKey(_) => formatter.write_str("ApiKey(..)"),
            Self::None => formatter.write_str("None"),
        }
    }
}

pub struct InnerCreds {
    creds: AccessTokenCredentials,
    token: RwLock<String>,
    implicit: bool,
}

impl GcpAuthenticator {
    async fn from_file(path: &str, scope: Scope) -> crate::Result<Self> {
        let credentials_content = tokio::fs::read_to_string(path)
            .await
            .map_err(|source| GcpError::ReadCredentials { source })?;

        let (credentials_json, credential_type) = parse_credentials(&credentials_content)?;
        let creds = build_file_credentials(credentials_json, credential_type.as_str(), scope)?;
        let token = RwLock::new(fetch_token(&creds, false).await?);

        Ok(Self::Credentials(Arc::new(InnerCreds {
            creds,
            token,
            implicit: false,
        })))
    }

    async fn new_implicit(scope: Scope) -> crate::Result<Self> {
        let creds = credentials::Builder::default()
            .with_scopes([scope.as_scope()])
            .build_access_token_credentials()
            .map_err(|error| GcpError::InvalidCredentials {
                message: error.to_string(),
            })?;
        let token = RwLock::new(fetch_token(&creds, true).await?);

        Ok(Self::Credentials(Arc::new(InnerCreds {
            creds,
            token,
            implicit: true,
        })))
    }

    fn from_api_key(api_key: &str) -> crate::Result<Self> {
        BASE64_URL_SAFE
            .decode(api_key)
            .map_err(|source| GcpError::InvalidApiKey { source })?;
        Ok(Self::ApiKey(api_key.into()))
    }

    pub fn make_token(&self) -> Option<String> {
        match self {
            Self::Credentials(inner) => Some(inner.make_token()),
            Self::ApiKey(_) | Self::None => None,
        }
    }

    pub fn apply<T>(&self, request: &mut http::Request<T>) {
        if let Some(token) = self.make_token() {
            request
                .headers_mut()
                .insert(AUTHORIZATION, token.parse().unwrap());
        }
        self.apply_uri(request.uri_mut());
    }

    pub fn apply_uri(&self, uri: &mut Uri) {
        match self {
            Self::Credentials(_) | Self::None => (),
            Self::ApiKey(api_key) => {
                let mut parts = uri.clone().into_parts();
                let path = parts
                    .path_and_query
                    .as_ref()
                    .map_or("/", PathAndQuery::path);
                let paq = format!("{path}?key={api_key}");
                // The API key is verified above to only contain
                // URL-safe characters. That key is added to a path
                // that came from a successfully parsed URI. As such,
                // re-parsing the string cannot fail.
                parts.path_and_query =
                    Some(paq.parse().expect("Could not re-parse path and query"));
                *uri = Uri::from_parts(parts).expect("Could not re-parse URL");
            }
        }
    }

    pub fn spawn_regenerate_token(&self) -> watch::Receiver<()> {
        let (sender, receiver) = watch::channel(());
        tokio::spawn(self.clone().token_regenerator(sender));
        receiver
    }

    async fn token_regenerator(self, sender: watch::Sender<()>) {
        match self {
            Self::Credentials(inner) => {
                let mut deadline = Duration::from_secs(TOKEN_REFRESH_INTERVAL_SECS);
                loop {
                    debug!(
                        deadline = deadline.as_secs(),
                        "Sleeping before refreshing GCP authentication token.",
                    );
                    tokio::time::sleep(deadline).await;

                    match inner.regenerate_token().await {
                        Ok(changed) => {
                            deadline = Duration::from_secs(TOKEN_REFRESH_INTERVAL_SECS);
                            // Keep watcher notification behavior stable for call sites
                            // that use this signal to re-establish long-lived streams.
                            sender.send_replace(());
                            if changed {
                                debug!("GCP authentication token renewed.");
                            } else {
                                debug!("GCP authentication token remains unchanged.");
                            }
                        }
                        Err(error) => {
                            error!(
                                message = "Failed to update GCP authentication token.",
                                %error
                            );
                            deadline = Duration::from_secs(TOKEN_ERROR_RETRY_SECS);
                        }
                    }
                }
            }
            Self::ApiKey(_) | Self::None => {
                // This keeps the sender end of the watch open without
                // actually sending anything, effectively creating an
                // empty watch stream.
                sender.closed().await
            }
        }
    }
}

impl InnerCreds {
    async fn regenerate_token(&self) -> crate::Result<bool> {
        let token = fetch_token(&self.creds, self.implicit).await?;
        let mut current = self.token.write().unwrap();
        let changed = *current != token;
        if changed {
            *current = token;
        }
        Ok(changed)
    }

    fn make_token(&self) -> String {
        self.token.read().unwrap().clone()
    }
}

fn parse_credentials(credentials_content: &str) -> Result<(serde_json::Value, String), GcpError> {
    let parsed: serde_json::Value = serde_json::from_str(credentials_content)
        .map_err(|source| GcpError::ParseCredentials { source })?;

    let Some(credential_type) = parsed
        .get("type")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
    else {
        return Err(GcpError::InvalidCredentials {
            message: "credentials JSON is missing a `type` field".to_string(),
        });
    };

    if matches!(
        credential_type.as_str(),
        "service_account" | "external_account" | "impersonated_service_account" | "authorized_user"
    ) {
        Ok((parsed, credential_type))
    } else {
        Err(GcpError::InvalidCredentialType { credential_type })
    }
}

fn build_file_credentials(
    credentials_json: serde_json::Value,
    credential_type: &str,
    scope: Scope,
) -> Result<AccessTokenCredentials, GcpError> {
    let credentials = match credential_type {
        "service_account" => service_account::Builder::new(credentials_json)
            .with_access_specifier(service_account::AccessSpecifier::from_scopes([
                scope.as_scope()
            ]))
            .build_access_token_credentials(),
        "external_account" => external_account::Builder::new(credentials_json)
            .with_scopes([scope.as_scope()])
            .build_access_token_credentials(),
        "impersonated_service_account" => impersonated::Builder::new(credentials_json)
            .with_scopes([scope.as_scope()])
            .build_access_token_credentials(),
        "authorized_user" => user_account::Builder::new(credentials_json)
            .with_scopes([scope.as_scope()])
            .build_access_token_credentials(),
        _ => unreachable!("credential type validated before calling build_file_credentials"),
    };

    credentials.map_err(|error| GcpError::InvalidCredentials {
        message: error.to_string(),
    })
}

async fn fetch_token(creds: &AccessTokenCredentials, implicit: bool) -> Result<String, GcpError> {
    debug!("Fetching GCP authentication token.");
    creds
        .access_token()
        .await
        .map(|token| format!("Bearer {}", token.token))
        .map_err(|error| {
            if implicit {
                GcpError::GetImplicitToken {
                    message: error.to_string(),
                }
            } else {
                GcpError::GetToken {
                    message: error.to_string(),
                }
            }
        })
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use serde_json::json;
    use wiremock::{
        Mock, MockServer, Request, Respond, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;
    use crate::assert_downcast_matches;

    #[tokio::test]
    async fn fails_missing_creds() {
        let error = build_auth("").await.expect_err("build failed to error");
        let Some(error) = error.downcast_ref::<GcpError>() else {
            panic!("unexpected error type");
        };
        assert!(matches!(
            error,
            GcpError::GetImplicitToken { .. } | GcpError::InvalidCredentials { .. }
        ));
        // This should be a more relevant error
    }

    #[tokio::test]
    async fn skip_authentication() {
        let auth = build_auth(
            r#"
                skip_authentication = true
                api_key = "testing"
            "#,
        )
        .await
        .expect("build_auth failed");
        assert!(matches!(auth, GcpAuthenticator::None));
    }

    #[tokio::test]
    async fn uses_api_key() {
        let key = crate::test_util::random_string(16);

        let auth = build_auth(&format!(r#"api_key = "{key}""#))
            .await
            .expect("build_auth failed");
        assert!(matches!(auth, GcpAuthenticator::ApiKey(..)));

        assert_eq!(
            apply_uri(&auth, "http://example.com"),
            format!("http://example.com/?key={key}")
        );
        assert_eq!(
            apply_uri(&auth, "http://example.com/"),
            format!("http://example.com/?key={key}")
        );
        assert_eq!(
            apply_uri(&auth, "http://example.com/path"),
            format!("http://example.com/path?key={key}")
        );
        assert_eq!(
            apply_uri(&auth, "http://example.com/path1/"),
            format!("http://example.com/path1/?key={key}")
        );
    }

    #[tokio::test]
    async fn fails_bad_api_key() {
        let error = build_auth(r#"api_key = "abc%xyz""#)
            .await
            .expect_err("build failed to error");
        assert_downcast_matches!(error, GcpError, GcpError::InvalidApiKey { .. });
    }

    #[tokio::test]
    async fn uses_external_account_credentials() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "mock-access-token",
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "token_type": "Bearer",
                "expires_in": 3600
            })))
            .mount(&mock_server)
            .await;

        let (credentials_path, _tempdir) =
            create_external_account_credentials(&mock_server.uri()).await;

        let auth = build_auth(&format!(r#"credentials_path = "{credentials_path}""#))
            .await
            .expect("build_auth failed");

        assert!(matches!(auth, GcpAuthenticator::Credentials(..)));
        assert_eq!(
            auth.make_token().as_deref(),
            Some("Bearer mock-access-token")
        );
    }

    #[tokio::test]
    async fn regenerate_token_notifies_watchers() {
        let mock_server = MockServer::start().await;
        let token_counter = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/v1/token"))
            .respond_with(RotatingTokenResponder {
                token_counter: Arc::clone(&token_counter),
            })
            .mount(&mock_server)
            .await;

        let (credentials_path, _tempdir) =
            create_external_account_credentials(&mock_server.uri()).await;

        let auth = build_auth(&format!(r#"credentials_path = "{credentials_path}""#))
            .await
            .expect("build_auth failed");

        let mut token_generator = auth.spawn_regenerate_token();
        tokio::time::timeout(Duration::from_secs(5), token_generator.changed())
            .await
            .expect("timed out waiting for token refresh")
            .expect("token watcher failed");
    }

    fn apply_uri(auth: &GcpAuthenticator, uri: &str) -> String {
        let mut uri: Uri = uri.parse().unwrap();
        auth.apply_uri(&mut uri);
        uri.to_string()
    }

    async fn build_auth(toml: &str) -> crate::Result<GcpAuthenticator> {
        let config: GcpAuthConfig = toml::from_str(toml).expect("Invalid TOML");
        config.build(Scope::Compute).await
    }

    async fn create_external_account_credentials(
        mock_server_uri: &str,
    ) -> (String, tempfile::TempDir) {
        let tempdir = tempfile::tempdir().expect("failed to create temp dir");
        let subject_token_path = tempdir.path().join("subject.token");
        tokio::fs::write(&subject_token_path, "header.payload.signature")
            .await
            .expect("failed to write subject token");

        let credentials = json!({
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/test-pool/providers/test-provider",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": format!("{mock_server_uri}/v1/token"),
            "credential_source": {
                "file": subject_token_path,
                "format": {
                    "type": "text"
                }
            }
        });

        let credentials_path = tempdir.path().join("credentials.json");
        tokio::fs::write(&credentials_path, credentials.to_string())
            .await
            .expect("failed to write credentials file");

        let credentials_path = credentials_path.to_string_lossy().replace('\\', "\\\\");

        (credentials_path, tempdir)
    }

    struct RotatingTokenResponder {
        token_counter: Arc<AtomicUsize>,
    }

    impl Respond for RotatingTokenResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let token_value = self.token_counter.fetch_add(1, Ordering::Relaxed);
            ResponseTemplate::new(200).set_body_json(json!({
                "access_token": format!("mock-access-token-{token_value}"),
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "token_type": "Bearer",
                "expires_in": 3600
            }))
        }
    }
}
