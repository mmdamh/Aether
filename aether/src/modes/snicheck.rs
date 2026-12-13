//! `--sni-check`: one real MASQUE connection per server name, so a client can show which names
//! this network lets through and how long each takes. Nothing is served and nothing is kept.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::*;
use crate::tunnelping::{masque_http_ping, MasquePingParams};
use crate::{lastconn, quic, sni, tls};

const ATTEMPT: Duration = Duration::from_secs(7);
const PEERS_PER_NAME: usize = 2;
const FALLBACK_PEERS: &[&str] = &[
    "162.159.198.2:443",
    "162.159.198.1:443",
    "162.159.199.2:443",
];

pub(crate) fn requested() -> Option<String> {
    crate::settings::var("AETHER_SNI_CHECK")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn names_of(list: &str) -> Result<Vec<String>> {
    Ok(match sni::parse(list)? {
        sni::Setting::Auto => sni::POOL.iter().map(|name| name.to_string()).collect(),
        sni::Setting::Names(names) => names,
    })
}

fn candidate_peers(pinned: Option<&str>, cached: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
    if let Some(pinned) = pinned.map(str::trim).filter(|value| !value.is_empty()) {
        let peer = pinned
            .parse()
            .map_err(|_| AetherError::from(TunnelError::BadPeer(pinned.to_string())))?;
        return Ok(vec![peer]);
    }
    let mut peers: Vec<SocketAddr> = Vec::new();
    for peer in cached
        .into_iter()
        .take(2)
        .chain(FALLBACK_PEERS.iter().filter_map(|peer| peer.parse().ok()))
    {
        if !peers.contains(&peer) {
            peers.push(peer);
        }
    }
    Ok(peers)
}

pub(crate) async fn run(list: &str, base_config: &str) -> Result<()> {
    let names = names_of(list)?;
    let config_path = crate::provision::masque_config_path(base_config);
    let identity = crate::provision::load_or_provision_masque(&config_path).await?;
    let ech = masque::resolve_ech().await?;
    let _session = tls::EchSession::start(ech.clone());

    let carrier = if masque_h2::enabled() {
        lastconn::CARRIER_MASQUE_H2
    } else {
        lastconn::CARRIER_MASQUE_H3
    };
    let cached = lastconn::load(&crate::provision::lastconn_path(&config_path))
        .map(|last| lastconn::usable_peers(&last, carrier))
        .unwrap_or_default();
    let peers = candidate_peers(crate::settings::var("AETHER_PEER").ok().as_deref(), cached)?;
    let opener = crate::opener::current()?;
    let noize = noize_config();

    log::info!("[sni-check] start {}", names.len());
    // Every name starts at the gateway that answered last, so one dead address does not cost
    // each of them a timeout.
    let mut first = 0;
    for name in names {
        let mut answered = None;
        for step in 0..peers.len().min(PEERS_PER_NAME) {
            let at = (first + step) % peers.len();
            let params = MasquePingParams {
                peer: peers[at],
                sni: name.clone(),
                opener,
                authority: quic::default_authority().to_string(),
                path: quic::default_path().to_string(),
                cert_pem: identity.cert_pem.clone(),
                key_pem: identity.key_pem.clone(),
                ech_config_list: ech.clone(),
                noize: noize.clone(),
                local_ipv4: parse_local_v4(&identity.ipv4),
                local_ipv4_str: identity.ipv4.clone(),
                local_ipv6_str: identity.ipv6.clone(),
            };
            let started = Instant::now();
            match masque_http_ping(&params, ATTEMPT).await {
                Ok(_) => {
                    answered = Some(started.elapsed());
                    first = at;
                    break;
                }
                Err(e) => log::debug!("[sni-check] {name} via {}: {e}", peers[at]),
            }
        }
        match answered {
            Some(took) => log::info!("[sni-check] ok {name} {}", took.as_millis()),
            None => log::info!("[sni-check] fail {name}"),
        }
    }
    log::info!("[sni-check] done");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn auto_checks_the_whole_pool_and_a_list_only_its_names() {
        assert_eq!(names_of("auto").unwrap().len(), sni::POOL.len());
        assert_eq!(
            names_of("a.example.com,b.example.com").unwrap(),
            vec!["a.example.com", "b.example.com"]
        );
        assert!(names_of("1.1.1.1").is_err());
    }

    #[test]
    fn a_pinned_peer_is_the_only_one() {
        let peers = candidate_peers(Some("192.0.2.1:443"), vec![at("192.0.2.2:443")]).unwrap();
        assert_eq!(peers, vec![at("192.0.2.1:443")]);
        assert!(candidate_peers(Some("nonsense"), Vec::new()).is_err());
    }

    #[test]
    fn the_last_gateways_come_first_and_none_twice() {
        let peers = candidate_peers(
            None,
            vec![
                at("162.159.198.1:443"),
                at("192.0.2.2:443"),
                at("192.0.2.3:443"),
            ],
        )
        .unwrap();
        assert_eq!(
            peers,
            vec![
                at("162.159.198.1:443"),
                at("192.0.2.2:443"),
                at("162.159.198.2:443"),
                at("162.159.199.2:443"),
            ]
        );
    }
}
