use crate::error::{Result, ServerError};
use rand::seq::SliceRandom;
use rand::SeedableRng;
use rand_chacha::ChaCha12Rng;
use shared::server::egress::check_dns_allowed_for_domain;
use shared::server::egress::{cache_ip_for_allowlist, EgressDestinations};
use shared::DNS_PROXY_VSOCK_PORT;
use shared::{
    bridge::{Bridge, BridgeInterface, Direction},
    server::Listener,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DNS_SERVER_OVERRIDE_KEY: &str = "EV_CONTROL_PLANE_DNS_SERVER";

// All 6 default resolvers must fit within the data plane's 10s lookup limit.
const RESOLVER_TIMEOUT: Duration = Duration::from_millis(1500);

// https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1
const RCODE_SERVFAIL: u8 = 2;
const RCODE_REFUSED: u8 = 5;

lazy_static::lazy_static! {
  pub static ref DNS_SERVERS: Vec<IpAddr> = vec![
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),        // Cloudflare Primary
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),        // Google Primary
    IpAddr::V4(Ipv4Addr::new(208, 67, 222, 222)), // OpenDNS Primary
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),        // Cloudflare Secondary
    IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),        // Google Secondary
    IpAddr::V4(Ipv4Addr::new(208, 67, 220, 220))  // OpenDNS Secondary
  ];
}

pub fn read_dns_server_ips_from_env_var() -> Option<Vec<IpAddr>> {
    std::env::var(DNS_SERVER_OVERRIDE_KEY).ok().map(|env_var| {
        env_var
            .split(',')
            .filter_map(|dns_addr| dns_addr.parse::<IpAddr>().ok())
            .collect()
    })
}

pub struct DnsProxy {
    dns_server_ips: Vec<IpAddr>,
}

impl std::default::Default for DnsProxy {
    fn default() -> Self {
        Self {
            dns_server_ips: DNS_SERVERS.clone(),
        }
    }
}

impl DnsProxy {
    pub fn new(ips: Vec<IpAddr>) -> Self {
        Self {
            dns_server_ips: ips,
        }
    }

    pub async fn listen(self) -> Result<()> {
        let mut server =
            Bridge::get_listener(DNS_PROXY_VSOCK_PORT, Direction::HostToEnclave).await?;

        let allowed_domains = shared::server::egress::get_egress_allow_list_from_env();
        let mut rng = ChaCha12Rng::from_entropy();
        loop {
            let domains = allowed_domains.clone();
            match server.accept().await {
                Ok(mut stream) => {
                    let mut dns_services: Vec<SocketAddr> = self
                        .dns_server_ips
                        .iter()
                        .map(|ip| SocketAddr::new(*ip, 53))
                        .collect();
                    dns_services.shuffle(&mut rng);
                    tokio::spawn(async move {
                        if let Err(e) =
                            Self::proxy_dns_connection(&dns_services, &mut stream, &domains).await
                        {
                            log::error!("Error proxying dns connection: {e}");
                        }
                    });
                }
                Err(e) => log::error!("Error accepting connection in DNS proxy - {e:?}"),
            }
        }
        #[allow(unreachable_code)]
        Ok(())
    }

    async fn remote_dns_socket(dns_service: &SocketAddr) -> Result<UdpSocket> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(dns_service).await?;
        Ok(socket)
    }

    async fn proxy_dns_connection<T: AsyncRead + AsyncWrite + Unpin>(
        dns_services: &[SocketAddr],
        stream: &mut T,
        allowed_domains: &EgressDestinations,
    ) -> Result<()> {
        let mut request_buffer = [0; 512];
        let packet_size = stream.read(&mut request_buffer).await?;
        let request = &request_buffer[..packet_size];

        let mut failure_response = None;
        for dns_service in dns_services {
            let target_ip = dns_service.ip();
            let dns_req_timing = std::time::Instant::now();
            let dns_lookup = timeout(
                RESOLVER_TIMEOUT,
                Self::lookup(dns_service, request, allowed_domains),
            )
            .await
            .unwrap_or_else(|e| Err(ServerError::Io(e.into())));
            let elapsed = dns_req_timing.elapsed().as_millis();
            match dns_lookup {
                Ok(response) => {
                    let rcode = response[3] & 0x0f;
                    if matches!(rcode, RCODE_SERVFAIL | RCODE_REFUSED) {
                        log::error!("DNS failure response from {target_ip}. Response code: {rcode}. Elapsed: {elapsed}ms");
                        failure_response = Some(response);
                        continue;
                    }
                    stream.write_all(&response).await?;
                    stream.flush().await?;
                    log::info!(
                        "DNS Resolved successfully after: {elapsed}ms. Response code: {rcode}"
                    );
                    return Ok(());
                }
                Err(ServerError::EgressError(e)) => {
                    log::error!("DNS Connection to {target_ip} rejected with egress error: {e}");
                    return Ok(());
                }
                Err(e) => log::error!(
                    "Error proxying dns connection to {target_ip}: {e}. Elapsed: {elapsed}ms"
                ),
            }
        }
        if let Some(response) = failure_response {
            stream.write_all(&response).await?;
            stream.flush().await?;
        }
        Ok(())
    }

    async fn lookup(
        dns_service: &SocketAddr,
        request: &[u8],
        allowed_domains: &EgressDestinations,
    ) -> Result<Vec<u8>> {
        log::info!("Proxying request to remote: {}", dns_service.ip());
        let socket = Self::remote_dns_socket(dns_service).await?;
        check_dns_allowed_for_domain(request, allowed_domains)?;
        socket.send(request).await?;
        let mut response_buffer = [0; 512];
        let (amt, _) = socket.recv_from(&mut response_buffer).await?;
        let response = &response_buffer[..amt];
        cache_ip_for_allowlist(response)?;
        Ok(response.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::server::egress::get_egress_allow_list;

    const QUERY: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

    fn response_with_rcode(rcode: u8) -> Vec<u8> {
        let mut response = QUERY.to_vec();
        response[2] |= 0x80;
        response[3] |= rcode;
        response
    }

    async fn resolver(response: Vec<u8>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0; 512];
            let (amt, src) = socket.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..amt], QUERY);
            socket.send_to(&response, src).await.unwrap();
        });
        addr
    }

    async fn resolve(resolvers: &[SocketAddr]) -> Vec<u8> {
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(QUERY).await.unwrap();
        let allowed = get_egress_allow_list("example.com".to_string());
        timeout(
            Duration::from_secs(5),
            DnsProxy::proxy_dns_connection(resolvers, &mut server, &allowed),
        )
        .await
        .unwrap()
        .unwrap();
        drop(server);

        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        received
    }

    #[tokio::test]
    async fn falls_through_to_next_resolver_when_first_is_silent() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolvers = [
            silent.local_addr().unwrap(),
            resolver(response_with_rcode(0)).await,
        ];
        assert_eq!(resolve(&resolvers).await, response_with_rcode(0));
    }

    #[tokio::test]
    async fn falls_through_to_next_resolver_on_failure_response() {
        for rcode in [RCODE_SERVFAIL, RCODE_REFUSED] {
            let resolvers = [
                resolver(response_with_rcode(rcode)).await,
                resolver(response_with_rcode(0)).await,
            ];
            assert_eq!(resolve(&resolvers).await, response_with_rcode(0));
        }
    }

    #[tokio::test]
    async fn returns_nxdomain_without_failover() {
        let resolvers = [
            resolver(response_with_rcode(3)).await,
            resolver(response_with_rcode(0)).await,
        ];
        assert_eq!(resolve(&resolvers).await, response_with_rcode(3));
    }

    #[tokio::test]
    async fn returns_failure_response_when_no_resolver_succeeds() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolvers = [
            resolver(response_with_rcode(RCODE_SERVFAIL)).await,
            silent.local_addr().unwrap(),
        ];
        assert_eq!(
            resolve(&resolvers).await,
            response_with_rcode(RCODE_SERVFAIL)
        );
    }
}
