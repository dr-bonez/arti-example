use std::net::SocketAddr;

use arti_client::config::onion_service::OnionServiceConfigBuilder;
use arti_client::{TorClient, TorClientConfig};
use futures::StreamExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tor_cell::relaycell::msg::Connected;
use tor_hscrypto::pk::{HsId, HsIdKeypair};
use tor_hsservice::HsNickname;
use tor_keymgr::config::ArtiKeystoreKind;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::tokio::TokioRustlsRuntime;

#[derive(Debug, Clone, Copy)]
pub struct OnionAddress(pub HsId);
impl std::fmt::Display for OnionAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        safelog::DisplayRedacted::fmt_unredacted(&self.0, f)
    }
}
impl PartialEq for OnionAddress {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_ref() == other.0.as_ref()
    }
}
impl Eq for OnionAddress {}
impl PartialOrd for OnionAddress {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        self.0.as_ref().partial_cmp(other.0.as_ref())
    }
}
impl Ord for OnionAddress {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.as_ref().cmp(other.0.as_ref())
    }
}

pub struct TorSecretKey(pub HsIdKeypair);
impl TorSecretKey {
    pub fn onion_address(&self) -> OnionAddress {
        OnionAddress(HsId::from(self.0.as_ref().public().to_bytes()))
    }
    pub fn from_bytes(bytes: [u8; 64]) -> Result<Self, anyhow::Error> {
        Ok(Self(
            tor_llcrypto::pk::ed25519::ExpandedKeypair::from_secret_key_bytes(bytes)
                .ok_or_else(|| anyhow::anyhow!("invalid ed25519 expanded secret key"))?
                .into(),
        ))
    }
    pub fn generate() -> Self {
        Self(
            tor_llcrypto::pk::ed25519::ExpandedKeypair::from(
                &tor_llcrypto::pk::ed25519::Keypair::generate(&mut rand::rng()),
            )
            .into(),
        )
    }
}
impl Clone for TorSecretKey {
    fn clone(&self) -> Self {
        Self(HsIdKeypair::from(
            tor_llcrypto::pk::ed25519::ExpandedKeypair::from_secret_key_bytes(
                self.0.as_ref().to_secret_key_bytes(),
            )
            .unwrap(),
        ))
    }
}

#[tokio::main]
async fn main() {
    if let Err::<(), anyhow::Error>(e) = async {
        let mut config = TorClientConfig::builder();
        config
            .storage()
            .keystore()
            .primary()
            .kind(ArtiKeystoreKind::Ephemeral.into());
        let client = TorClient::with_runtime(TokioRustlsRuntime::current()?)
            .config(config.build()?)
            .create_unbootstrapped_async()
            .await?;
        let key = TorSecretKey::generate();
        let (new_service, stream) = client.launch_onion_service_with_hsid(
            OnionServiceConfigBuilder::default()
                .nickname(
                    key.onion_address()
                        .to_string()
                        .trim_end_matches(".onion")
                        .parse::<HsNickname>()?,
                )
                .build()?,
            key.clone().0,
        )?;
        let addr = new_service
            .onion_address()
            .map(|a| safelog::DisplayRedacted::display_unredacted(&a).to_string());
        let mut status_stream = new_service.status_events();
        tokio::spawn(async move {
            while let Some(status) = status_stream.next().await {
                eprintln!("{addr:?} status: {status:?}");
                if let Some(err) = status.current_problem() {
                    eprintln!("{err:?}");
                }
            }
        });
        let mut stream = tor_hsservice::handle_rend_requests(stream);
        while let Some(req) = stream.next().await {
            tokio::spawn({
                async move {
                    if let Err(e) = async {
                        let IncomingStreamRequest::Begin(begin) = req.request() else {
                            return req
                                .reject(tor_cell::relaycell::msg::End::new_with_reason(
                                    tor_cell::relaycell::msg::EndReason::DONE,
                                ))
                                .await
                                .map_err(anyhow::Error::from);
                        };
                        let target = SocketAddr::from(([192, 168, 122, 210], 80));
                        tokio::spawn(async move {
                            if let Err(e) = async {
                                let mut outgoing = TcpStream::connect(target).await?;
                                let mut incoming = req.accept(Connected::new_empty()).await?;
                                if let Err(e) =
                                    tokio::io::copy_bidirectional(&mut outgoing, &mut incoming)
                                        .await
                                {
                                    eprintln!("{e}");
                                    eprintln!("{e:?}");
                                }
                                incoming.flush().await?;
                                outgoing.flush().await?;
                                incoming.shutdown().await?;
                                outgoing.shutdown().await?;

                                Ok::<_, anyhow::Error>(())
                            }
                            .await
                            {
                                eprintln!("{e}");
                                eprintln!("{e:?}");
                            }
                        });
                        Ok::<_, anyhow::Error>(())
                    }
                    .await
                    {
                        eprintln!("{e}");
                        eprintln!("{e:?}");
                    }
                }
            });
        }

        Ok(())
    }
    .await
    {
        eprintln!("{e}");
        eprintln!("{e:?}");
    }
}
