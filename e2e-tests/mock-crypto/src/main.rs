use axum::{routing::post, Router};
use axum::{extract, Json};
use axum_server::tls_rustls::RustlsConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ServerConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::convert::Infallible;
use axum::response::IntoResponse;
use axum::http::StatusCode;
use axum::http::HeaderMap;

mod encrypt_mock;

lazy_static::lazy_static! {
  static ref APP_UUID: String = std::env::var("EV_APP_UUID").expect("No app id given");
  static ref API_KEY: String = std::env::var("EV_API_KEY").expect("No api key given");
}

#[tokio::main]
async fn main() {
  tokio::join!(
    run_https_server(7676),
    run_http_server(7677),
  );
}

async fn run_https_server(port: u16) {
  let tls_key = std::env::var("MOCK_CRYPTO_KEY").expect("No key given");
  let tls_cert = std::env::var("MOCK_CRYPTO_CERT").expect("No cert given");

  let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(tls_cert.as_bytes())
    .collect::<Result<_, _>>()
    .expect("Failed to parse cert");

  let key = PrivatePkcs8KeyDer::pem_slice_iter(tls_key.as_bytes())
    .next()
    .expect("No private key given")
    .expect("Failed to parse pk");

  let tls_cfg = ServerConfig::builder_with_provider(std::sync::Arc::new(
    rustls::crypto::aws_lc_rs::default_provider(),
  ))
    .with_safe_default_protocol_versions()
    .expect("Failed to set protocol versions")
    .with_no_client_auth()
    .with_single_cert(cert_chain, PrivateKeyDer::Pkcs8(key))
    .expect("Failed to build server");
  let tls_cfg = std::sync::Arc::new(tls_cfg);

  let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
  let router = get_router();
  println!("Starting https mock e3 on {port}");
  axum_server::bind_rustls(addr, RustlsConfig::from_config(tls_cfg))
      .serve(router.into_make_service())
      .await
      .expect("Could not bind https server");
}

async fn run_http_server(port: u16) {
  let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
  let router = get_router();
  println!("Starting http mock e3 on {port}");
  let listener = tokio::net::TcpListener::bind(addr)
      .await
      .expect("Could not bind http server");
  axum::serve(listener, router)
      .await
      .expect("Could not bind http server");
}

fn get_router() -> Router {
  Router::new()
    .route("/encrypt", post(encryption_handler))
    .route("/decrypt", post(decryption_handler))
    .route("/authenticate", post(authentication_handler))
}

fn encrypt(value: &mut Value) {
  if value.is_object() {
    value.as_object_mut().unwrap().values_mut().for_each(encrypt);
  } else if value.is_array() {
    value.as_array_mut().unwrap().iter_mut().for_each(encrypt);
  } else {
    *value = encrypt_mock::encrypt(value.clone());
  }
}

fn decrypt(value: &mut Value) {
  if value.is_object() {
    value.as_object_mut().unwrap().values_mut().for_each(decrypt);
  } else if value.is_array() {
    value.as_array_mut().unwrap().iter_mut().for_each(decrypt);
  } else if value.is_string() { // all encrypted values are strings
    let str_val = encrypt_mock::convert_value_to_string(&value);
    match encrypt_mock::decrypt(str_val) {
      Ok(decrypted) => {
        *value = decrypted;
      },
      Err(e) => {
        eprintln!("Failed to decrypt: {e:?}");
      }
    }
  }
}

async fn encryption_handler(
  extract::Json(mut request_payload): extract::Json<RequestPayload>
) -> Result<Json<RequestPayload>, Infallible> {
  println!("[Mock Crypto API] - Recieved request to encrypt!");
  encrypt(request_payload.data_mut());
  Ok(Json(request_payload))
}

async fn decryption_handler(
  extract::Json(mut payload): extract::Json<Value>,
) -> Result<impl IntoResponse, Infallible> {
  println!("[Mock Crypto API] - Recieved request to decrypt!");
  decrypt(&mut payload);
  Ok(Json(payload))
}

async fn authentication_handler(headers: HeaderMap) -> impl IntoResponse {
  match headers.get("api-key") {
    Some(key) => {
      if key.to_str().unwrap() == "e0hrSRE7NYXmyoG7aAlRbu/Vgly7ak/4dkqCnB044+VH+xuJkMwiIGt2C4xBQ82um7AwsOX/rvytn4Hlb6izsw==" {
        println!("[Mock Crypto API] - Recieved request to authenticate!");
        StatusCode::OK
      } else {
        println!("[Mock Crypto API] - Invalid API key recieved");
        StatusCode::UNAUTHORIZED
      }
    },
    None => return StatusCode::UNAUTHORIZED
  }
}

#[derive(Debug, Deserialize, Serialize)]
struct RequestPayload {
  data: Value
}

impl RequestPayload {
  fn data_mut(&mut self) -> &mut Value {
    &mut self.data
  }
}
