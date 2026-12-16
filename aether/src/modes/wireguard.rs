use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::{
    aethernoize_config, count_tunnel_end, exit_policy_guard, scan_settings_from_env, team_endpoint,
    Listeners, TunnelError, TunnelExit, TUNNEL_MTU,
};
use crate::error::{AetherError, Result};
use crate::prompt::{select_ip_version, select_scan_mode_str, want_quick_reconnect};
use crate::{
    account, aethernoize, exitloc, lastconn, netstack, prober, sysprofile, wg_prober, wireguard,
};

pub(crate) async fn select_wg_peers(
    identity: &account::Identity,
    mode_str: &str,
    ip: prober::IpScan,
    want: usize,
    avoid: &HashSet<IpAddr>,
) -> Result<Vec<SocketAddr>> {
    log::info!(
        "[*] hunting for {want} working WireGuard endpoint(s) (handshake + data-plane verification)"
    );
    let mode = wg_prober::WgScanMode::parse(mode_str);

    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;

    let ports = wireguard::WG_PORTS.to_vec();
    let excluded: HashSet<SocketAddr> = avoid
        .iter()
        .flat_map(|address| {
            ports
                .iter()
                .map(move |port| SocketAddr::new(*address, *port))
        })
        .collect();

    if !avoid.is_empty() {
        log::info!(
            "[*] the scan leaves out {} address(es) already taken by the other hop",
            avoid.len()
        );
    }

    let probe = wg_prober::WgProbe {
        private_key: std::sync::Arc::new(private_key),
        peer_public_key: std::sync::Arc::new(peer_public),
        client_id: identity.client_id,
        local_ipv4: identity.local_ipv4()?,
        aethernoize: aethernoize_config(),
        ports,
        ip,
        excluded,
    };

    let found = wg_prober::hunt_wg_endpoints(&probe, mode, want).await?;

    let picked: Vec<wg_prober::WgProbeResult> = found
        .into_iter()
        .filter(|pr| !avoid.contains(&pr.ip))
        .take(want)
        .collect();

    if picked.is_empty() {
        return Err(AetherError::NoCleanEndpoint);
    }

    for pr in &picked {
        log::info!(
            "[+] selected WireGuard endpoint {}:{} (rtt {:?})",
            pr.ip,
            pr.port,
            pr.rtt
        );
    }

    Ok(picked
        .into_iter()
        .map(|pr| SocketAddr::new(pr.ip, pr.port))
        .collect())
}

fn wg_keepalive_secs() -> u16 {
    crate::settings::var("AETHER_WG_KEEPALIVE")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(5)
}

fn wg_profile_candidates() -> Vec<(String, aethernoize::AetherNoizeConfig)> {
    let primary = crate::settings::var("AETHER_NOIZE").unwrap_or_else(|_| "balanced".to_string());
    log::info!("[+] aethernoize primary profile: {primary}");

    let mut names = vec![primary.clone()];
    if crate::settings::var("AETHER_WG_NO_PROFILE_RETRY").is_err() {
        for fallback in ["balanced", "aggressive", "light", "off"] {
            if !names.iter().any(|n| n.eq_ignore_ascii_case(fallback)) {
                names.push(fallback.to_string());
            }
        }
    }

    names
        .into_iter()
        .map(|n| {
            let cfg = aethernoize::from_profile(&n);
            (n, cfg)
        })
        .collect()
}

async fn hunt_wg_peer_with_profile(
    identity: &account::Identity,
    mode_str: &str,
    ip: prober::IpScan,
    profile: aethernoize::AetherNoizeConfig,
    excluded: &HashSet<SocketAddr>,
) -> Result<SocketAddr> {
    let mode = wg_prober::WgScanMode::parse(mode_str);
    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;

    let probe = wg_prober::WgProbe {
        private_key: std::sync::Arc::new(private_key),
        peer_public_key: std::sync::Arc::new(peer_public),
        client_id: identity.client_id,
        local_ipv4: identity.local_ipv4()?,
        aethernoize: profile,
        ports: wireguard::WG_PORTS.to_vec(),
        ip,
        excluded: excluded.clone(),
    };

    let best = wg_prober::hunt_best_wg_endpoint(&probe, mode).await?;
    Ok(SocketAddr::new(best.ip, best.port))
}

pub(crate) fn wg_reconnect_delay() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_WG_RECONNECT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(2);
    std::time::Duration::from_secs(secs)
}

fn wg_endpoint_cooldown() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_WG_ENDPOINT_COOLDOWN_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(300);
    std::time::Duration::from_secs(secs)
}

async fn hunt_wg_peer(
    identity: &account::Identity,
    candidates: &[(String, aethernoize::AetherNoizeConfig)],
    mode_str: &str,
    ip: prober::IpScan,
    excluded: &HashSet<SocketAddr>,
) -> Result<(SocketAddr, aethernoize::AetherNoizeConfig, String)> {
    let multi = candidates.len() > 1;
    for (name, profile) in candidates {
        log::info!(
            "[*] hunting for a working WireGuard endpoint (handshake + data-plane verification, aethernoize='{name}')"
        );
        match hunt_wg_peer_with_profile(identity, mode_str, ip, profile.clone(), excluded).await {
            Ok(peer) => {
                log::info!(
                    "[+] selected WireGuard endpoint {peer} using aethernoize profile '{name}'"
                );
                return Ok((peer, profile.clone(), name.clone()));
            }
            Err(e) => {
                if multi {
                    log::warn!("[-] profile '{name}' found no data-plane endpoint: {e}; trying next profile");
                } else {
                    log::warn!("[-] profile '{name}' found no data-plane endpoint: {e}");
                }
            }
        }
    }
    Err(AetherError::NoCleanEndpoint)
}

fn pinned_peer() -> Option<String> {
    crate::settings::var("AETHER_WG_PEER")
        .ok()
        .or_else(|| crate::settings::var("AETHER_PEER").ok())
}

pub(crate) async fn run_wireguard(
    identity: account::Identity,
    listeners: Listeners,
    lastconn_path: String,
) -> Result<()> {
    let candidates = wg_profile_candidates();

    if let Some(helper) = crate::handoff::wireguard_helper() {
        return run_wireguard_handed_off(identity, listeners, candidates, helper).await;
    }

    let forced = pinned_peer();

    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;
    let ipv4 = identity.local_ipv4()?;

    let mut quick: Option<(SocketAddr, aethernoize::AetherNoizeConfig, String)> = None;

    if forced.is_none() {
        if let Some(assigned) = team_endpoint() {
            log::info!("[*] verifying the endpoint the organization assigned: {assigned}");
            for (name, profile) in &candidates {
                match wireguard::verify_endpoint(
                    &wireguard::Probe {
                        peer: assigned,
                        private_key,
                        peer_public,
                        client_id: identity.client_id,
                        local_ipv4: ipv4,
                        aethernoize: profile,
                        keepalive: None,
                    },
                    std::time::Duration::from_secs(8),
                )
                .await
                {
                    Ok(rtt) => {
                        log::info!(
                            "[+] the assigned endpoint {assigned} works with profile '{name}' (rtt {rtt:?}); skipping the scan"
                        );
                        quick = Some((assigned, profile.clone(), name.clone()));
                        break;
                    }
                    Err(e) => {
                        log::debug!(
                            "[-] assigned endpoint {assigned} failed profile '{name}': {e}"
                        );
                    }
                }
            }
            if quick.is_none() {
                log::warn!(
                    "[-] the assigned endpoint {assigned} did not pass validation; falling back to scanning"
                );
            }
        }
    }

    if forced.is_none() && quick.is_none() {
        if let Some(cached) = lastconn::load(&lastconn_path) {
            let ring = lastconn::usable_peers(&cached, lastconn::CARRIER_WIREGUARD);
            if !ring.is_empty() && want_quick_reconnect(&cached).await {
                let profile = aethernoize::from_profile(&cached.profile);
                for peer in ring {
                    log::info!("[*] verifying cached WireGuard endpoint {peer} before reuse");
                    match wireguard::verify_endpoint(
                        &wireguard::Probe {
                            peer,
                            private_key,
                            peer_public,
                            client_id: identity.client_id,
                            local_ipv4: ipv4,
                            aethernoize: &profile,
                            keepalive: None,
                        },
                        std::time::Duration::from_secs(6),
                    )
                    .await
                    {
                        Ok(rtt) => {
                            log::info!(
                                "[+] cached endpoint {peer} still works (rtt {:?}); skipping scan",
                                rtt
                            );
                            quick = Some((peer, profile.clone(), cached.profile.clone()));
                            break;
                        }
                        Err(e) => {
                            log::warn!(
                                "[-] cached endpoint {peer} no longer answers ({e}); trying the next one"
                            );
                        }
                    }
                }
                if quick.is_none() {
                    log::warn!("[-] no remembered endpoint answers; scanning fresh");
                }
            }
        }
    }

    let (mode_str, ip) = if forced.is_some() || quick.is_some() {
        scan_settings_from_env()
    } else {
        let mode_str = select_scan_mode_str("").await;
        let ip = select_ip_version().await;
        (mode_str, ip)
    };

    let mut last_good: Option<(SocketAddr, aethernoize::AetherNoizeConfig, String)> = None;
    let mut consecutive_fails_on_peer: u32 = 0;
    let mut endpoint_cooldowns: HashMap<SocketAddr, Instant> = HashMap::new();
    const MAX_CONSECUTIVE_FAILS: u32 = 2;

    loop {
        let now = Instant::now();
        endpoint_cooldowns.retain(|_, until| *until > now);
        if consecutive_fails_on_peer >= MAX_CONSECUTIVE_FAILS {
            if let Some((peer, _, _)) = last_good.take() {
                let cooldown = wg_endpoint_cooldown();
                endpoint_cooldowns.insert(peer, now + cooldown);
                log::warn!(
                    "[-] endpoint {peer} failed {consecutive_fails_on_peer} times in a row; excluding it for {:?}",
                    cooldown
                );
            }
            consecutive_fails_on_peer = 0;
        }

        let (peer, profile, profile_name) = if let Some(q) = quick.take() {
            q
        } else {
            let retried = match &last_good {
                Some((p, profile, _)) => {
                    log::info!(
                        "[*] retrying last known-good WireGuard endpoint {p} before rescanning"
                    );
                    match wireguard::verify_endpoint(
                        &wireguard::Probe {
                            peer: *p,
                            private_key,
                            peer_public,
                            client_id: identity.client_id,
                            local_ipv4: ipv4,
                            aethernoize: profile,
                            keepalive: None,
                        },
                        std::time::Duration::from_secs(6),
                    )
                    .await
                    {
                        Ok(_) => Some(last_good.clone().unwrap()),
                        Err(e) => {
                            log::warn!("[-] last known-good endpoint {p} no longer responds ({e}); rescanning");
                            None
                        }
                    }
                }
                None => None,
            };

            match retried {
                Some(v) => v,
                None => {
                    if let Some(ref p) = forced {
                        let peer: SocketAddr = p
                            .parse()
                            .map_err(|_| AetherError::from(TunnelError::BadPeer(p.to_string())))?;
                        log::info!("[+] using forced peer {peer} (probe skipped)");

                        let mut chosen = None;
                        for (name, profile) in &candidates {
                            log::info!(
                                "[*] testing forced peer {peer} with aethernoize profile '{name}'"
                            );
                            match wireguard::verify_endpoint(
                                &wireguard::Probe {
                                    peer,
                                    private_key,
                                    peer_public,
                                    client_id: identity.client_id,
                                    local_ipv4: ipv4,
                                    aethernoize: profile,
                                    keepalive: None,
                                },
                                std::time::Duration::from_secs(10),
                            )
                            .await
                            {
                                Ok(rtt) => {
                                    log::info!(
                                        "[+] profile '{}' passed handshake + data-plane (rtt {:?})",
                                        name,
                                        rtt
                                    );
                                    chosen = Some((peer, profile.clone(), name.clone()));
                                    break;
                                }
                                Err(e) => {
                                    log::warn!("[-] profile '{name}' failed on forced peer: {e}");
                                }
                            }
                        }
                        match chosen {
                            Some(v) => v,
                            None => {
                                log::warn!(
                                    "[-] forced peer {peer} failed with every aethernoize profile; retrying shortly"
                                );
                                tokio::time::sleep(wg_reconnect_delay()).await;
                                continue;
                            }
                        }
                    } else {
                        let excluded: HashSet<SocketAddr> =
                            endpoint_cooldowns.keys().copied().collect();
                        match hunt_wg_peer(&identity, &candidates, &mode_str, ip, &excluded).await {
                            Ok(v) => v,
                            Err(e) => {
                                log::warn!("[-] no usable WireGuard endpoint found: {e}; rescanning shortly");
                                tokio::time::sleep(wg_reconnect_delay()).await;
                                continue;
                            }
                        }
                    }
                }
            }
        };

        log::info!("[+] using cloudflare edge {peer}");

        if forced.is_none() {
            lastconn::save(
                &lastconn_path,
                &peer.to_string(),
                &profile_name,
                lastconn::CARRIER_WIREGUARD,
            );
        }

        let is_same_peer_as_before = last_good.as_ref().map(|(p, _, _)| *p) == Some(peer);
        if !is_same_peer_as_before {
            consecutive_fails_on_peer = 0;
        }
        last_good = Some((peer, profile.clone(), profile_name));

        let started = Instant::now();
        match run_wireguard_tunnel(
            identity.clone(),
            peer,
            profile,
            wg_keepalive_secs(),
            &listeners,
            None,
        )
        .await
        {
            Ok(()) => log::warn!("[-] WireGuard tunnel closed; reconnecting"),
            Err(e) => log::warn!("[-] WireGuard tunnel ended: {e}; reconnecting"),
        }
        consecutive_fails_on_peer = count_tunnel_end(consecutive_fails_on_peer, started.elapsed());

        tokio::time::sleep(wg_reconnect_delay()).await;
    }
}

fn wg_tunnel_validate_timeout() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_WG_VALIDATE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(10);
    std::time::Duration::from_secs(secs)
}

/// The handshake goes through a helper that has to dial Cloudflare first, so it gets longer.
fn wg_handoff_validate_timeout() -> std::time::Duration {
    wg_tunnel_validate_timeout().max(std::time::Duration::from_secs(20))
}

/// How a session that began through a helper gets onto this line: `roam` (default) keeps the
/// session and moves its data packets, so no second handshake can change the exit; `handshake`
/// shakes hands again from here; `auto` tries `roam` first and falls back to `handshake`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandoffMove {
    Roam,
    Handshake,
    Auto,
}

fn handoff_move(value: Option<&str>) -> HandoffMove {
    match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("handshake") => HandoffMove::Handshake,
        Some("auto") => HandoffMove::Auto,
        _ => HandoffMove::Roam,
    }
}

/// How long the second handshake from this line, and its first data round trips, may take.
fn wg_handoff_move_timeout() -> std::time::Duration {
    let secs = crate::settings::var("AETHER_WG_MOVE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(120))
        .unwrap_or(12);
    std::time::Duration::from_secs(secs)
}

/// The endpoint a handed-off tunnel dials: the one named, the one the organization assigned, or the
/// first consumer WireGuard address. The same address is dialled from the helper and from this
/// line, so both reach the datacenter their own route leads to. None of them is probed from here
/// first: Cloudflare takes the exit of a WireGuard key from the first handshake it sees, and a
/// probe from this line would be that handshake.
fn handed_off_peer() -> Result<SocketAddr> {
    let peer = match pinned_peer() {
        Some(text) => text
            .parse::<SocketAddr>()
            .map_err(|_| AetherError::from(TunnelError::BadPeer(text.clone())))?,
        None => team_endpoint().unwrap_or_else(|| {
            let seed = wireguard::wg_seeds_v4()
                .first()
                .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
                .unwrap_or_else(|| std::net::IpAddr::from([162, 159, 192, 1]));
            SocketAddr::new(seed, wireguard::WG_PORTS[0])
        }),
    };
    if peer.is_ipv6() {
        return Err(crate::handoff::HandoffError::Ipv6Peer(peer).into());
    }
    Ok(peer)
}

async fn run_wireguard_handed_off(
    identity: account::Identity,
    listeners: Listeners,
    candidates: Vec<(String, aethernoize::AetherNoizeConfig)>,
    helper: crate::handoff::WgHelper,
) -> Result<()> {
    let peer = handed_off_peer()?;
    let (profile_name, profile) = candidates
        .into_iter()
        .next()
        .ok_or_else(|| AetherError::from(TunnelError::BadPeer("no profile".to_string())))?;
    log::info!(
        "[*] [handoff] WireGuard handshake with {peer} through the helper, then on this line (aethernoize '{profile_name}'); no endpoint is scanned or tried from this line first"
    );

    let mut fails_in_a_row: u32 = 0;
    loop {
        let started = Instant::now();
        match run_wireguard_tunnel(
            identity.clone(),
            peer,
            profile.clone(),
            wg_keepalive_secs(),
            &listeners,
            Some(&helper),
        )
        .await
        {
            Ok(()) => log::warn!("[-] WireGuard tunnel closed; reconnecting"),
            Err(e) => log::warn!("[-] WireGuard tunnel ended: {e}; reconnecting"),
        }
        fails_in_a_row = count_tunnel_end(fails_in_a_row, started.elapsed());
        let wait = wg_reconnect_delay() * (1 + fails_in_a_row.min(5));
        tokio::time::sleep(wait).await;
    }
}

/// The first handshake, sent through what `--handshake-via` named. A SOCKS5 relay takes the
/// handshake to Cloudflare; a NAT64 does the same from this line's own IPv6, one public NAT64 after
/// the other until one gets an answer.
async fn handshake_through(
    helper: &crate::handoff::WgHelper,
    probe: &wireguard::Probe<'_>,
) -> Result<(std::time::Duration, wireguard::EstablishedSession)> {
    match helper {
        crate::handoff::WgHelper::Proxy(proxy) => {
            crate::upstream::through(
                proxy.clone(),
                wireguard::verify_endpoint_keep_session(probe, wg_handoff_validate_timeout()),
            )
            .await
        }
        crate::handoff::WgHelper::Nat64(prefixes) => {
            let std::net::IpAddr::V4(v4) = probe.peer.ip() else {
                return Err(crate::handoff::HandoffError::Ipv6Peer(probe.peer).into());
            };
            let mut prefixes = prefixes.clone();
            crate::nat64::good_first(&mut prefixes);
            let each = wg_tunnel_validate_timeout().min(std::time::Duration::from_secs(8));
            for prefix in &prefixes {
                let address = prefix.embed(v4);
                let dial = SocketAddr::new(std::net::IpAddr::V6(address), probe.peer.port());
                let name = crate::nat64::name_of(address);
                match wireguard::verify_endpoint_dialed(probe, each, Some(dial)).await {
                    Ok(done) => {
                        crate::nat64::remember(prefix);
                        log::info!(
                            "[+] [handoff] the WireGuard handshake went through the NAT64 {name}"
                        );
                        return Ok(done);
                    }
                    Err(e) => {
                        log::warn!("[-] [handoff] the NAT64 {name} carried no handshake: {e}")
                    }
                }
            }
            Err(AetherError::from(TunnelError::Validation(
                "no NAT64 carried the handshake; this needs IPv6 on this line, and a SOCKS5 helper works without it".to_string(),
            )))
        }
    }
}

pub(crate) async fn run_wireguard_tunnel(
    identity: account::Identity,
    peer: SocketAddr,
    aethernoize: aethernoize::AetherNoizeConfig,
    keepalive: u16,
    listeners: &Listeners,
    helper: Option<&crate::handoff::WgHelper>,
) -> Result<()> {
    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;
    let ipv4 = identity.local_ipv4()?;

    log::info!("[*] validating WireGuard tunnel with {peer} (handshake + data-plane) before serving socks5...");
    let probe = wireguard::Probe {
        peer,
        private_key,
        peer_public,
        client_id: identity.client_id,
        local_ipv4: ipv4,
        aethernoize: &aethernoize,
        keepalive: Some(keepalive),
    };
    let verified = match helper {
        Some(helper) => handshake_through(helper, &probe).await,
        None => wireguard::verify_endpoint_keep_session(&probe, wg_tunnel_validate_timeout()).await,
    };
    let (_, mut session) =
        verified.map_err(|e| AetherError::from(TunnelError::Validation(e.to_string())))?;
    if helper.is_some() {
        log::info!(
            "[+] [handoff] the first WireGuard handshake went through the helper (that is where the exit is read)"
        );
        let total = wg_handoff_move_timeout();
        let how = handoff_move(crate::settings::var("AETHER_WG_MOVE").ok().as_deref());
        let no_answer = |what: &str, e: &dyn std::fmt::Display| {
            AetherError::from(TunnelError::Validation(format!(
                "{what} got no answer from this line ({e}); the helper and this line probably reach different Cloudflare datacenters, so a helper in another location may work (one that reaches the same datacenter as this line)"
            )))
        };
        let took = match how {
            HandoffMove::Roam => {
                log::info!("[*] [handoff] the same session goes on from this line (no second handshake, so the exit stays the one the first handshake got)");
                session
                    .roam_to_direct(total)
                    .await
                    .map_err(|e| no_answer("the session the helper opened", &e))?
            }
            HandoffMove::Handshake => {
                log::info!("[*] [handoff] a second handshake from this line");
                session
                    .move_to_direct(total)
                    .await
                    .map_err(|e| no_answer("a second handshake", &e))?
            }
            HandoffMove::Auto => {
                log::info!("[*] [handoff] the same session goes on from this line; a second handshake only if that gets no answer");
                match session
                    .roam_to_direct(total.min(std::time::Duration::from_secs(6)))
                    .await
                {
                    Ok(took) => took,
                    Err(e) => {
                        log::warn!(
                            "[-] [handoff] the session did not follow ({e}); shaking hands again from this line, and the exit may now be the one of this line"
                        );
                        session
                            .move_to_direct(total)
                            .await
                            .map_err(|e| no_answer("a second handshake", &e))?
                    }
                }
            }
        };
        log::info!("[+] [handoff] moved to this line in {took:?}");
    }
    log::info!("[+] wireguard tunnel validated (end-to-end data confirmed); serving socks5");

    let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());
    let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());

    let tunnel = wireguard::WgTunnel::from_established(
        session,
        std::sync::Arc::new(aethernoize),
        inbound_tx,
        ipv4,
    );

    let stack = netstack::spawn(
        &identity.ipv4,
        &identity.ipv6,
        TUNNEL_MTU,
        inbound_rx,
        outbound_tx,
    )?;

    let policy = exitloc::Policy::from_env();
    exitloc::settle(&stack, &policy, "wireguard").await?;

    let tunnel_result = tokio::select! {
        result = tunnel.run(outbound_rx) => result,
        reason = exit_policy_guard(&stack, &policy) => return Err(reason),
        never = listeners.serve(&stack) => match never {},
    };

    drop(stack);

    match tunnel_result {
        Ok(()) => Ok(()),
        Err(e) => Err(AetherError::from(TunnelError::WireGuardExited(
            e.to_string(),
        ))),
    }
}

pub(crate) async fn establish_wg(
    identity: &account::Identity,
    peer: SocketAddr,
    mtu: usize,
    obfuscate: bool,
    keepalive: u16,
    label: &'static str,
) -> Result<(netstack::StackHandle, TunnelExit)> {
    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;

    let ipv4 = identity.local_ipv4()?;

    let profile = if obfuscate {
        aethernoize_config()
    } else {
        aethernoize::from_profile("off")
    };

    log::info!("[*] [{label}] validating WireGuard tunnel with {peer} (handshake + data-plane)...");
    let (_, session) = wireguard::verify_endpoint_keep_session(
        &wireguard::Probe {
            peer,
            private_key,
            peer_public,
            client_id: identity.client_id,
            local_ipv4: ipv4,
            aethernoize: &profile,
            keepalive: Some(keepalive),
        },
        wg_tunnel_validate_timeout(),
    )
    .await
    .map_err(|e| {
        AetherError::from(TunnelError::LabelledValidation {
            label: label.to_string(),
            reason: e.to_string(),
        })
    })?;
    log::info!("[+] [{label}] wireguard tunnel validated (end-to-end data confirmed)");

    let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());
    let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());

    let tunnel = wireguard::WgTunnel::from_established(
        session,
        std::sync::Arc::new(profile),
        inbound_tx,
        ipv4,
    );
    let stack = netstack::spawn(&identity.ipv4, &identity.ipv6, mtu, inbound_rx, outbound_tx)?;

    let exit = tokio::spawn(async move {
        match tunnel.run(outbound_rx).await {
            Ok(()) => {
                log::warn!("[-] [{label}] wireguard tunnel closed");
                Ok(())
            }
            Err(e) => {
                log::warn!("[-] [{label}] wireguard tunnel exited: {e}");
                Err(AetherError::from(TunnelError::Labelled {
                    label: label.to_string(),
                    reason: e.to_string(),
                }))
            }
        }
    });

    Ok((stack, exit))
}

#[cfg(test)]
mod handoff_move_tests {
    use super::{handoff_move, HandoffMove};

    #[test]
    fn the_session_roams_unless_asked_otherwise() {
        assert_eq!(handoff_move(None), HandoffMove::Roam);
        assert_eq!(handoff_move(Some("")), HandoffMove::Roam);
        assert_eq!(handoff_move(Some("nonsense")), HandoffMove::Roam);
        assert_eq!(handoff_move(Some("roam")), HandoffMove::Roam);
        assert_eq!(handoff_move(Some(" Handshake ")), HandoffMove::Handshake);
        assert_eq!(handoff_move(Some("AUTO")), HandoffMove::Auto);
    }
}
