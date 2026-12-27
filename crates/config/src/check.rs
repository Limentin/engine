use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use http::uri::Authority;
use http::{HeaderName, StatusCode};
use limentin_base::{Name, UnixSocket};
use limentin_expression::{Field, Moment, Template};

pub use limentin_config_rules::basics::{
  ConfigError, Result, above_zero, check_name, count, seconds, wrong,
};

use crate::access::{check_api_keys, check_credentials, check_sign_in, check_tokens};
use crate::ai::{
  check_ai, check_ai_pools, check_mcp, check_picker, check_pickers, check_providers,
};
use crate::cache::{Cache, check_cache};
use crate::check_health::{check_agent, check_health};
use crate::check_observe::{check_access_log, check_error_log, check_shared, check_traces};
use crate::check_plugin::check_plugin;
use crate::check_quic::{
  check_http3, check_pool_http3, check_quic, check_sessions, check_webtransport,
};
use crate::check_rule::{Names, check_counter, check_split, check_table};
use crate::check_stream::{
  check_hash_texts, check_interfaces, check_neighbours, check_pools, check_start, check_stream,
};
use crate::check_webrtc::check_webrtc;
use crate::cluster::check_cluster;
use crate::dns::{
  check_dns, check_dns_pools, check_gateways, check_sites, check_zones, streams_of,
};
use crate::fastcgi::{check_fastcgi, check_kind, check_params, check_uses};
use crate::files::check_files;
use crate::filter::{check_bots, check_filter};
use crate::forward::{check_forward_proxy, check_places};
use crate::mqtt::{check_mqtt, check_mqtt_places};
use crate::route::{check_fits, check_jumps, check_route_name};
use crate::{
  Acme, Action, Adaptive, ApiKeys, Balance, Bots, Buffering, Certificate, ClientCertificates,
  Coding, Compression, Config, Counter, Credentials, Failing, Filter, Fits, HostPattern, Http3,
  Keep, Key, Levels, Limiter, Limits, Listener, Network, Passive, Plugin, PluginKind, Pool,
  PoolHttp3, PoolTls, PostQuantum, Protocol, ProxyProtocol, Queue, Retry, Route, Rule, Server,
  ServerName, ServerState, SignIn, Source, Split, Sticky, StickyBy, Table, Tls, TlsVersion, Tokens,
  Transparent, UdpListener, Unavailable, VirtualServer, file, file_access, file_filter, file_rule,
};

/// The most servers of one pool, and tries for one request. More is a mistake.
const MOST_SERVERS: usize = 1000;
const MOST_ATTEMPTS: u32 = 100;
const LARGEST_WEIGHT: u32 = 1000;
const MOST_THREADS: u32 = 1024;
const MOST_KEPT: u32 = 10_000;
/// Connections that wait for the gateway to take them.
const BACKLOG: u32 = 1024;
/// Each address needs a socket of its own.
const MOST_PORTS: u16 = 1000;

pub fn check(file: file::File, gateway: &str) -> Result<Config> {
  let has_nothing = file.virtual_servers.is_empty()
    && file.streams.is_empty()
    && file.forward_proxies.is_empty()
    && file.mqtt.is_empty()
    && file.dns.is_empty();
  // With a config API, everything else can come later.
  if has_nothing && file.admin.socket.is_none() {
    return wrong(
      "the config needs at least one virtual server, stream, forward proxy, mqtt or dns, or an \
       [admin] socket to add them later"
        .to_owned(),
    );
  }

  let limits = check_limits(&file.limits)?;
  let mut pool_names = HashSet::new();
  let mut pools = Vec::new();
  for pool in file.pools {
    let pool = check_pool(pool, limits.connect_timeout)?;
    if !pool_names.insert(pool.name.clone()) {
      return wrong(format!("two pools are named {}", pool.name));
    }
    pools.push(pool);
  }

  let names = check_names(
    pool_names,
    Parts {
      policies: file.policies,
      tables: file.tables,
      splits: file.splits,
      counters: file.counters,
      limiters: file.limiters,
      plugins: file.plugins,
      caches: file.caches,
      tokens: file.tokens,
      sign_ins: file.sign_ins,
      api_keys: file.api_keys,
      credentials: file.credentials,
      filters: file.filters,
      bots: file.bots,
      signers: file.plugin_signers.iter().map(PathBuf::from).collect(),
    },
  )?;
  let Named {
    names: known,
    tables,
    splits,
    counters,
    limiters,
    plugins,
    caches,
    tokens,
    sign_ins,
    api_keys,
    credentials,
    filters,
    bots,
  } = names;
  for pool in &pools {
    let params = pool.fastcgi.iter().flat_map(|fastcgi| &fastcgi.params);
    for (name, value) in params {
      let place = format!("pool {}: fastcgi: {name}", pool.name);
      known.fields(&place, value.fields())?;
    }
  }

  let mut names = HashSet::new();
  let mut taken = HashSet::new();
  let mut virtual_servers = Vec::new();
  for mut server in file.virtual_servers {
    for route in &mut server.routes {
      let general = file.limits.max_request_bytes;
      route.max_request_bytes.get_or_insert(general);
    }
    let server = check_virtual_server(server, &known)?;
    check_jumps(&server)?;
    if !names.insert(server.name.clone()) {
      return wrong(format!("two virtual servers are named {}", server.name));
    }
    // `None` stands for "every other host", which only one of them can answer for.
    let hosts: Vec<Option<HostPattern>> = if server.hosts.is_empty() {
      vec![None]
    } else {
      server.hosts.iter().cloned().map(Some).collect()
    };
    for listen in &server.listen {
      let default = server.default_on.contains(listen).then_some(None);
      for host in hosts.iter().chain(&default) {
        if server.enabled && !taken.insert((*listen, host.clone())) {
          return wrong(format!(
            "virtual server {}: another one, or itself, already has one of its hosts on {listen}",
            server.name
          ));
        }
      }
    }
    virtual_servers.push(server);
  }
  let mut udp_used = HashSet::new();
  let mut streams = Vec::new();
  let mut all_streams = Vec::new();
  for stream in file.streams {
    let stream = check_stream(stream, &known)?;
    if !names.insert(stream.name.clone()) {
      return wrong(format!(
        "stream {}: another stream or a virtual server has this name",
        stream.name
      ));
    }
    all_streams.push(stream);
  }
  let sites = check_sites(file.sites, &known)?;
  let dns_zones = check_zones(file.dns_zones, &sites, &known)?;
  let with_tls = file.listeners.iter().filter(|one| one.tls.is_some());
  let with_tls = with_tls
    .filter_map(|one| one.address.parse().ok())
    .collect();
  let mut dns = Vec::new();
  for one in file.dns {
    let (idle, connections) = (one.idle_seconds, one.connections);
    let (one, rules) = check_dns(one, &dns_zones, &known)?;
    if !names.insert(one.name.clone()) {
      return wrong(format!("dns {}: something else has this name", one.name));
    }
    all_streams.extend(streams_of(&one, &rules, idle, connections, &with_tls)?);
    dns.push(one);
  }
  for stream in all_streams {
    let kind = if stream.dns { "dns" } else { "stream" };
    let what = format!("{kind} {}", stream.name);
    let mut hosts: Vec<Option<HostPattern>> = stream.hosts.iter().cloned().map(Some).collect();
    if hosts.is_empty() {
      hosts.push(None);
    }
    for listen in stream.listen.iter().filter(|_| stream.enabled) {
      let is_free = match stream.protocol {
        Protocol::Udp => udp_used.insert(*listen),
        Protocol::Tcp => hosts
          .iter()
          .all(|host| taken.insert((*listen, host.clone()))),
      };
      if !is_free {
        return wrong(format!(
          "{what}: another one, or itself, already has {listen}, or one of its hosts there"
        ));
      }
    }
    streams.push(stream);
  }

  let mut forward_proxies = Vec::new();
  for proxy in file.forward_proxies {
    let proxy = check_forward_proxy(proxy, &known)?;
    if !names.insert(proxy.name.clone()) {
      return wrong(format!(
        "forward proxy {}: something else has this name",
        proxy.name
      ));
    }
    forward_proxies.push(proxy);
  }
  let mqtt = check_mqtt(file.mqtt, &known)?;
  for one in &mqtt {
    if !names.insert(one.name.clone()) {
      return wrong(format!("mqtt {}: something else has this name", one.name));
    }
  }

  let ai_providers = check_providers(file.ai_providers, &known)?;
  let admin_socket = file.admin.socket.clone().map(PathBuf::from);
  let admin = crate::admin::check_admin(file.admin)?;
  let mut routes = virtual_servers.iter().flat_map(|server| &server.routes);
  if admin.users.is_empty() && routes.any(|route| route.admin) {
    return wrong("admin: a route for the config API needs users under [admin]".to_owned());
  }
  let ai = check_ai(file.ai, &ai_providers, &known)?;
  let mcp = check_mcp(file.mcp, &known)?;
  check_ai_pools(&ai_providers, &mcp, &pools)?;
  check_pickers(&pools)?;
  check_uses(&pools, &virtual_servers, &streams)?;
  check_params(&pools, &known)?;
  check_hash_texts(&pools, &streams, &known)?;
  for server in &virtual_servers {
    for route in &server.routes {
      let ways = [
        (
          "ai",
          &route.ai,
          ai.iter().map(|one| &one.name).collect::<Vec<_>>(),
        ),
        ("mcp", &route.mcp, mcp.iter().map(|one| &one.name).collect()),
        ("dns", &route.dns, dns.iter().map(|one| &one.name).collect()),
      ];
      for (what, name, all) in ways {
        if let Some(name) = name.as_ref().filter(|name| !all.contains(name)) {
          return wrong(format!(
            "virtual server {}: route {}: there is no {what} named {name}",
            server.name, route.path
          ));
        }
      }
    }
  }

  let mut trusted_proxies = Vec::new();
  for text in &file.trusted_proxies {
    let Some(network) = Network::parse(text) else {
      return wrong(format!(
        "trusted_proxies: {text:?} is not a network, write for example 10.0.0.0/8"
      ));
    };
    trusted_proxies.push(network);
  }

  let others: HashSet<SocketAddr> = taken.iter().map(|(listen, _)| *listen).collect();
  let mut used = others.clone();
  let enabled = forward_proxies.iter().filter(|proxy| proxy.enabled);
  used.extend(enabled.flat_map(|proxy| &proxy.listen));
  check_mqtt_places(&mqtt, &used, &virtual_servers, &pools)?;
  let enabled = mqtt.iter().filter(|one| one.enabled);
  used.extend(enabled.flat_map(|one| &one.listen));
  let of_streams = |protocol: Protocol| {
    let streams = streams.iter().filter(move |one| one.protocol == protocol);
    streams.flat_map(|stream| stream.listen.iter().copied())
  };
  let written = virtual_servers
    .iter()
    .flat_map(|server| server.listen.iter().copied())
    .chain(of_streams(Protocol::Tcp))
    .chain(
      forward_proxies
        .iter()
        .flat_map(|proxy| proxy.listen.iter().copied()),
    )
    .chain(mqtt.iter().flat_map(|one| one.listen.iter().copied()))
    .collect();
  let udp_written = of_streams(Protocol::Udp).collect();
  let acme = file.acme.map(check_acme).transpose()?;
  let mut certificates: Vec<Certificate> = Vec::new();
  for certificate in file.certificates {
    let name = check_name("certificate", &certificate.name)?;
    if certificates.iter().any(|other| other.name == name) {
      return wrong(format!("two certificates are named {name}"));
    }
    certificates.push(check_certificate(name, certificate, acme.as_ref())?);
  }
  let mut udp_options = Vec::new();
  let mut tcp_options = Vec::new();
  for listener in file.listeners {
    match check_protocol("listener", &listener.protocol)? {
      Protocol::Tcp => tcp_options.push(listener),
      Protocol::Udp => udp_options.push(listener),
    }
  }
  let udp_listeners = check_udp_listeners(udp_options, &udp_used, &udp_written)?;
  let mut listeners = check_listeners(
    tcp_options,
    &used,
    &written,
    &certificates,
    !trusted_proxies.is_empty(),
  )?;
  check_places(&forward_proxies, &others, &listeners)?;
  let of_http = virtual_servers.iter().filter(|server| server.enabled);
  let of_http = of_http.flat_map(|server| &server.listen).chain(
    forward_proxies
      .iter()
      .filter(|proxy| proxy.enabled && proxy.http)
      .flat_map(|proxy| &proxy.listen),
  );
  let of_http: HashSet<SocketAddr> = of_http.copied().collect();
  for listener in &mut listeners {
    let mut proxies = forward_proxies.iter();
    listener.any_address = proxies.any(|proxy| {
      proxy.transparent == Some(Transparent::Tproxy) && proxy.listen.contains(&listener.address)
    });
  }
  check_http3(&mut listeners, &of_http, &udp_listeners)?;
  check_neighbours(&streams, &virtual_servers, &listeners)?;
  let tcp = listeners.iter();
  let tcp = tcp.map(|one| (one.address, one.interface.as_ref()));
  check_interfaces(&tcp.collect::<Vec<_>>())?;
  let udp = udp_listeners.iter();
  let udp = udp.map(|one| (one.address, one.interface.as_ref()));
  check_interfaces(&udp.collect::<Vec<_>>())?;
  let in_use = |name: &Name| {
    let mut tls = listeners
      .iter()
      .filter_map(|listener| listener.tls.as_ref());
    tls.any(|tls| tls.certificates.contains(name))
  };
  certificates.retain(|certificate| in_use(&certificate.name));
  let server_names: Vec<Name> = names.into_iter().collect();
  let mut access_logs = Vec::new();
  for (number, log) in file.access_logs.into_iter().enumerate() {
    access_logs.push(check_access_log(number + 1, log, &known, &server_names)?);
  }
  let mut error_logs = Vec::new();
  for (number, log) in file.error_logs.into_iter().enumerate() {
    error_logs.push(check_error_log(number + 1, log, &known, &server_names)?);
  }
  check_shared(&access_logs, &error_logs)?;
  let traces = file.traces.map(|traces| check_traces(traces, &known));
  let traces = traces.transpose()?;
  check_sessions(&virtual_servers, &listeners, &pools)?;
  let webrtc = check_webrtc(file.webrtc, &virtual_servers, &listeners, &udp_listeners)?;
  check_pools(&streams, &virtual_servers, traces.as_ref(), &pools)?;
  check_dns_pools(&streams, &pools)?;
  let cluster = file.cluster.map(|cluster| check_cluster(cluster, gateway));
  let cluster = cluster.transpose()?;
  check_gateways(&sites, cluster.as_ref())?;
  let metrics = file
    .metrics
    .map(|metrics| match metrics.listen.parse::<SocketAddr>() {
      Ok(address) if address.port() == 0 || !used.contains(&address) => Ok(address),
      Ok(_) => wrong(format!(
        "metrics: a virtual server listens on {}",
        metrics.listen
      )),
      Err(_) => wrong("metrics: listen is an address such as 127.0.0.1:9145".to_owned()),
    });
  Ok(Config {
    access_logs,
    error_logs,
    metrics: metrics.transpose()?,
    traces,
    listeners,
    udp_listeners,
    webrtc,
    quic: check_quic(file.quic)?,
    streams,
    forward_proxies,
    mqtt,
    dns,
    dns_zones,
    sites,
    ai_providers,
    ai,
    mcp,
    certificates,
    acme,
    virtual_servers,
    pools,
    trusted_proxies,
    limits,
    tables,
    splits,
    counters,
    limiters,
    plugins,
    caches,
    tokens,
    sign_ins,
    api_keys,
    credentials,
    filters,
    bots,
    admin_socket,
    admin,
    cookie_secret_file: file.cookie_secret_file.map(PathBuf::from),
    cluster,
  })
}

struct Named {
  names: Names,
  tables: Vec<Table>,
  splits: Vec<Split>,
  counters: Vec<Counter>,
  limiters: Vec<Limiter>,
  plugins: Vec<Plugin>,
  caches: Vec<Cache>,
  tokens: Vec<Tokens>,
  sign_ins: Vec<SignIn>,
  api_keys: Vec<ApiKeys>,
  credentials: Vec<Credentials>,
  filters: Vec<Filter>,
  bots: Vec<Bots>,
}

/// What of the file has a name that rules use.
struct Parts {
  policies: Vec<file_rule::Policy>,
  tables: Vec<file_rule::Table>,
  splits: Vec<file_rule::Split>,
  counters: Vec<file_rule::Counter>,
  limiters: Vec<file_rule::Limiter>,
  plugins: Vec<file_rule::Plugin>,
  caches: Vec<file_rule::Cache>,
  tokens: Vec<file_access::Tokens>,
  sign_ins: Vec<file_access::SignIn>,
  api_keys: Vec<file_access::ApiKeys>,
  credentials: Vec<file_access::Credentials>,
  filters: Vec<file_filter::Filter>,
  bots: Vec<file_filter::Bots>,
  signers: Vec<PathBuf>,
}

/// Everything that rules can name, each part checked with those before it.
fn check_names(pools: HashSet<Name>, parts: Parts) -> Result<Named> {
  let Parts {
    policies,
    tables,
    splits,
    counters,
    limiters,
    plugins,
    caches,
    tokens,
    sign_ins,
    api_keys,
    credentials,
    filters,
    bots,
    signers,
  } = parts;
  let mut names = Names {
    pools,
    ..Names::default()
  };
  let once = |what: &str, new: bool, name: &Name| {
    if new {
      Ok(())
    } else {
      wrong(format!("two {what} are named {name}"))
    }
  };
  let tables: Vec<Table> = tables.into_iter().map(check_table).collect::<Result<_>>()?;
  for table in &tables {
    if table.by.moment() == Moment::Answer {
      names.about_answers.insert(table.name.clone());
    }
    once(
      "tables",
      names.tables.insert(table.name.clone()),
      &table.name,
    )?;
  }
  let splits: Vec<Split> = splits.into_iter().map(check_split).collect::<Result<_>>()?;
  for split in &splits {
    once(
      "splits",
      names.splits.insert(split.name.clone()),
      &split.name,
    )?;
  }
  let counters: Vec<Counter> = counters
    .into_iter()
    .map(check_counter)
    .collect::<Result<_>>()?;
  for counter in &counters {
    let new = names.counters.insert(counter.name.clone());
    once("counters", new, &counter.name)?;
  }
  let limiters: Vec<Limiter> = limiters
    .into_iter()
    .map(|limiter| names.limiter(limiter))
    .collect::<Result<_>>()?;
  for limiter in &limiters {
    let new = names.limiters.insert(limiter.name.clone());
    once("limiters", new, &limiter.name)?;
  }
  let plugins: Vec<Plugin> = plugins
    .into_iter()
    .map(|plugin| check_plugin(plugin, &signers, &names))
    .collect::<Result<_>>()?;
  for plugin in &plugins {
    let new = names.plugins.insert(plugin.name.clone());
    once("plugins", new, &plugin.name)?;
  }
  let caches: Vec<Cache> = caches.into_iter().map(check_cache).collect::<Result<_>>()?;
  for cache in &caches {
    let new = names.caches.insert(cache.name.clone());
    once("caches", new, &cache.name)?;
    names.largest.insert(cache.name.clone(), cache.largest);
  }
  let folders = caches.iter().filter_map(|cache| cache.disk.as_ref());
  let mut seen = HashSet::new();
  for disk in folders {
    if !seen.insert(&disk.folder) {
      return wrong(format!(
        "two caches use the folder {}",
        disk.folder.display()
      ));
    }
  }
  let tokens: Vec<Tokens> = tokens
    .into_iter()
    .map(|one| check_tokens(one, &names))
    .collect::<Result<_>>()?;
  for one in &tokens {
    let new = names.tokens.insert(one.name.clone());
    once("tokens", new, &one.name)?;
  }
  let sign_ins: Vec<SignIn> = sign_ins
    .into_iter()
    .map(check_sign_in)
    .collect::<Result<_>>()?;
  let (mut paths, mut cookies) = (HashSet::new(), HashSet::new());
  for one in &sign_ins {
    let new = names.sign_ins.insert(one.name.clone());
    once("sign-ins", new, &one.name)?;
    if !paths.insert(&one.path) {
      return wrong(format!("two sign-ins have the same path {}", one.path));
    }
    if !cookies.insert(&one.cookie) {
      return wrong(format!("two sign-ins have the same cookie {}", one.cookie));
    }
  }
  let api_keys: Vec<ApiKeys> = api_keys
    .into_iter()
    .map(|one| check_api_keys(one, &names))
    .collect::<Result<_>>()?;
  for one in &api_keys {
    let new = names.api_keys.insert(one.name.clone());
    once("api_keys", new, &one.name)?;
  }
  let credentials: Vec<Credentials> = credentials
    .into_iter()
    .map(check_credentials)
    .collect::<Result<_>>()?;
  for one in &credentials {
    let new = names.credentials.insert(one.name.clone());
    once("credentials", new, &one.name)?;
  }
  let filters: Vec<Filter> = filters
    .into_iter()
    .map(check_filter)
    .collect::<Result<_>>()?;
  for one in &filters {
    let new = names.filters.insert(one.name.clone());
    once("filters", new, &one.name)?;
  }
  let bots: Vec<Bots> = bots.into_iter().map(check_bots).collect::<Result<_>>()?;
  for one in &bots {
    let new = names.bots.insert(one.name.clone());
    once("bots", new, &one.name)?;
  }
  for policy in policies {
    let name = check_name("policy", &policy.name)?;
    let new = names.policies.iter().all(|(other, _)| *other != name);
    once("policies", new, &name)?;
    let rules = names.rules(&format!("policy {name}"), &[], policy.rules)?;
    names.policies.push((name, rules));
  }
  // What a stream or a forward proxy can't use, because the key needs something that it doesn't
  // have.
  let lacking = |has: fn(&Field) -> bool| {
    let mut lacking = HashSet::new();
    let mut note = |what: &'static str, name: &Name, by: &Template| {
      let is_unknown = |field: &Field| match field {
        Field::Table(name) => lacking.contains(&("table", name.clone())),
        Field::Split(name) => lacking.contains(&("split", name.clone())),
        Field::Counter(name) => lacking.contains(&("counter", name.clone())),
        other => !has(other),
      };
      if by.fields().any(is_unknown) {
        lacking.insert((what, name.clone()));
      }
    };
    for table in &tables {
      note("table", &table.name, &table.by);
    }
    for split in &splits {
      note("split", &split.name, &split.by);
    }
    for counter in &counters {
      note("counter", &counter.name, &counter.by);
    }
    // They come last, because their keys can use the others.
    for limiter in &limiters {
      note("limiter", &limiter.name, &limiter.by);
    }
    for plugin in &plugins {
      for (_, fact) in &plugin.facts {
        note("plugin", &plugin.name, fact);
      }
    }
    lacking
  };
  let mut only_http = lacking(Field::is_for_streams);
  names.not_for_forward_proxies = lacking(Field::is_for_forward_proxies);
  names.not_for_mqtt = lacking(Field::is_for_mqtt);
  names.not_for_dns = lacking(Field::is_for_dns);
  // A service is asked about requests and answers, never about bytes.
  let services = plugins.iter();
  let services = services.filter(|one| matches!(one.kind, PluginKind::Service(_)));
  only_http.extend(services.map(|one| ("plugin", one.name.clone())));
  names.only_http = only_http;
  Ok(Named {
    names,
    tables,
    splits,
    counters,
    limiters,
    plugins,
    caches,
    tokens,
    sign_ins,
    api_keys,
    credentials,
    filters,
    bots,
  })
}

/// The options written down, and the usual ones for every other address in use.
fn check_listeners(
  listeners: Vec<file::Listener>,
  used: &HashSet<SocketAddr>,
  written: &HashSet<SocketAddr>,
  certificates: &[Certificate],
  trusts_someone: bool,
) -> Result<Vec<Listener>> {
  let mut checked: Vec<Listener> = Vec::new();
  for listener in listeners {
    let there: Vec<SocketAddr> = checked.iter().map(|other| other.address).collect();
    let (what, address) = check_listener_address(&listener.address, written, &there)?;
    if listener.proxy_protocol && !trusts_someone {
      return wrong(format!(
        "{what}: proxy_protocol needs trusted_proxies, or every client could choose its address"
      ));
    }
    let tls = listener
      .tls
      .map(|tls| check_tls(&what, tls, certificates))
      .transpose()?;
    checked.push(Listener {
      http2: listener.http2.unwrap_or(tls.is_some()),
      http3: match listener.http3 {
        Some(true) => Http3::On,
        Some(false) => Http3::Off,
        None => Http3::IfPossible,
      },
      http3_port: listener.http3_port,
      any_address: false,
      tls,
      address,
      proxy_protocol: listener.proxy_protocol,
      interface: listener.interface,
      backlog: above_zero(
        &format!("{what}: backlog"),
        listener.backlog.unwrap_or(BACKLOG),
      )?,
      keepalive: listener.keepalive.unwrap_or(true),
      receive_buffer: listener.receive_buffer,
      send_buffer: listener.send_buffer,
    });
  }
  checked.retain(|listener| used.contains(&listener.address));
  let mut others: Vec<SocketAddr> = used
    .iter()
    .filter(|address| checked.iter().all(|other| other.address != **address))
    .copied()
    .collect();
  others.sort_unstable();
  checked.extend(others.into_iter().map(|address| Listener {
    address,
    interface: None,
    proxy_protocol: false,
    backlog: BACKLOG,
    keepalive: true,
    receive_buffer: None,
    send_buffer: None,
    http2: false,
    http3: Http3::Off,
    http3_port: None,
    any_address: false,
    tls: None,
  }));
  Ok(checked)
}

/// What it is called in messages, and where it is.
fn check_listener_address(
  text: &str,
  written: &HashSet<SocketAddr>,
  there: &[SocketAddr],
) -> Result<(String, SocketAddr)> {
  let what = format!("listener {text:?}");
  let Ok(address) = text.parse() else {
    return wrong(format!("{what}: write an address, for example 0.0.0.0:80"));
  };
  if !written.contains(&address) {
    return wrong(format!("{what}: nothing listens there"));
  }
  if there.contains(&address) {
    return wrong(format!("{what}: it is there twice"));
  }
  Ok((what, address))
}

fn check_udp_listeners(
  listeners: Vec<file::Listener>,
  used: &HashSet<SocketAddr>,
  written: &HashSet<SocketAddr>,
) -> Result<Vec<UdpListener>> {
  let mut checked: Vec<UdpListener> = Vec::new();
  for listener in listeners {
    let there: Vec<SocketAddr> = checked.iter().map(|other| other.address).collect();
    let (what, address) = check_listener_address(&listener.address, written, &there)?;
    let only_tcp = listener.proxy_protocol
      || listener.http2.is_some()
      || listener.http3.is_some()
      || listener.http3_port.is_some()
      || listener.tls.is_some()
      || listener.backlog.is_some()
      || listener.keepalive.is_some();
    if only_tcp {
      return wrong(format!(
        "{what}: with UDP it only has interface, receive_buffer and send_buffer"
      ));
    }
    checked.push(UdpListener {
      address,
      interface: listener.interface,
      receive_buffer: listener.receive_buffer,
      send_buffer: listener.send_buffer,
    });
  }
  checked.retain(|listener| used.contains(&listener.address));
  let mut others: Vec<SocketAddr> = used
    .iter()
    .filter(|address| checked.iter().all(|other| other.address != **address))
    .copied()
    .collect();
  others.sort_unstable();
  checked.extend(others.into_iter().map(|address| UdpListener {
    address,
    interface: None,
    receive_buffer: None,
    send_buffer: None,
  }));
  Ok(checked)
}

pub fn check_protocol(what: &str, text: &str) -> Result<Protocol> {
  match text {
    "tcp" => Ok(Protocol::Tcp),
    "udp" => Ok(Protocol::Udp),
    other => wrong(format!("{what}: protocol is tcp or udp, not {other:?}")),
  }
}

/// `0.0.0.0:80`, or `0.0.0.0:6000-6010` for eleven of them.
pub fn check_listen(what: &str, texts: &[String]) -> Result<Vec<SocketAddr>> {
  let mut listen = Vec::new();
  for text in texts {
    let found = match text.rsplit_once(':') {
      Some((ip, ports)) if ports.contains('-') => check_range(ip, ports),
      _ => text.parse().ok().map(|address| vec![address]),
    };
    let Some(found) = found else {
      return wrong(format!(
        "{what}: {text:?} is not an address to listen on, write for example 0.0.0.0:80, or \
         0.0.0.0:6000-6010 for at most {MOST_PORTS} ports"
      ));
    };
    listen.extend(found);
  }
  if listen.is_empty() {
    return wrong(format!("{what}: it needs at least one address"));
  }
  Ok(listen)
}

fn check_range(ip: &str, ports: &str) -> Option<Vec<SocketAddr>> {
  let (from, to) = ports.split_once('-')?;
  let (from, to): (u16, u16) = (from.parse().ok()?, to.parse().ok()?);
  let count = to.checked_sub(from)?;
  if from == 0 || count >= MOST_PORTS {
    return None;
  }
  let first: SocketAddr = format!("{ip}:{from}").parse().ok()?;
  let all = (from..=to).map(|port| SocketAddr::new(first.ip(), port));
  Some(all.collect())
}

fn check_acme(acme: file::Acme) -> Result<Acme> {
  if !acme.terms_agreed {
    return wrong(
      "acme: read the terms of the authority, then write terms_agreed = true".to_owned(),
    );
  }
  if !acme.directory.starts_with("https://") {
    return wrong(format!("acme: {:?} is not a directory", acme.directory));
  }
  Ok(Acme {
    folder: acme.folder.into(),
    contact: acme.contact,
    directory: acme.directory,
    authorities: acme.authorities.map(PathBuf::from),
    dns_command: acme.dns_command.map(PathBuf::from),
    dns_wait: Duration::from_secs(u64::from(acme.dns_seconds)),
  })
}

fn check_certificate(
  name: Name,
  certificate: file::Certificate,
  acme: Option<&Acme>,
) -> Result<Certificate> {
  let what = format!("certificate {name}");
  let (chain, key) = match (certificate.certificate, certificate.key) {
    (Some(chain), Some(key)) if certificate.hosts.is_empty() => (chain.into(), key.into()),
    (None, None) if !certificate.hosts.is_empty() => {
      let Some(acme) = acme else {
        return wrong(format!(
          "{what}: automatic certificates need an [acme] table"
        ));
      };
      for host in &certificate.hosts {
        let Some(pattern) = check_host(host).filter(|_| host.contains('.')) else {
          return wrong(format!("{what}: {host:?} is not a public host"));
        };
        if matches!(pattern, HostPattern::Below(_)) && acme.dns_command.is_none() {
          return wrong(format!("{what}: {host} needs a dns_command under [acme]"));
        }
      }
      // One file for both, so that a new pair is there at once or not at all.
      let file = acme.folder.join(format!("{name}.pem"));
      (file.clone(), file)
    }
    _ => {
      return wrong(format!(
        "{what}: write certificate and key, or hosts for an automatic one"
      ));
    }
  };
  let serve = certificate.serve.iter().map(|host| match host.as_str() {
    "*" => Ok(None),
    host => check_host(host).map(Some).map_or_else(
      || wrong(format!("{what}: serve: {host:?} is not a host")),
      Ok,
    ),
  });
  Ok(Certificate {
    serve: serve.collect::<Result<_>>()?,
    name,
    chain,
    key,
    ocsp: certificate.ocsp.map(PathBuf::from),
    automatic: certificate
      .hosts
      .iter()
      .map(|host| host.to_ascii_lowercase())
      .collect(),
  })
}

fn check_tls(what: &str, tls: file::Tls, known: &[Certificate]) -> Result<Tls> {
  let mut certificates = Vec::new();
  for name in &tls.certificates {
    let name = check_name("certificate", name)?;
    if !known.iter().any(|certificate| certificate.name == name) {
      return wrong(format!("{what}: there is no certificate named {name}"));
    }
    certificates.push(name);
  }
  if certificates.is_empty() {
    return wrong(format!("{what}: tls needs at least one certificate"));
  }
  Ok(Tls {
    certificates,
    min_version: check_version(what, &tls.min_version)?,
    post_quantum: check_post_quantum(what, &tls.post_quantum, &tls.min_version)?,
    client_certificates: tls.client_certificates.map(|clients| ClientCertificates {
      authorities: clients.authorities.into(),
      required: clients.required,
      verify: clients.verify,
      revoked: clients.revoked.map(PathBuf::from),
      post_quantum_certificates: clients.post_quantum_certificates,
    }),
    early_data: tls.early_data,
  })
}

fn check_version(what: &str, text: &str) -> Result<TlsVersion> {
  match text {
    "1.2" => Ok(TlsVersion::V1_2),
    "1.3" => Ok(TlsVersion::V1_3),
    other => wrong(format!("{what}: min_version is 1.2 or 1.3, not {other:?}")),
  }
}

fn check_post_quantum(what: &str, text: &str, min_version: &str) -> Result<PostQuantum> {
  match text {
    "required" if min_version != "1.3" => wrong(format!(
      "{what}: post_quantum = \"required\" needs min_version = \"1.3\", older versions can't do it"
    )),
    "required" => Ok(PostQuantum::Required),
    "preferred" => Ok(PostQuantum::Preferred),
    "off" => Ok(PostQuantum::Off),
    other => wrong(format!(
      "{what}: post_quantum is required, preferred or off, not {other:?}"
    )),
  }
}

pub fn check_pool_tls(what: &str, tls: file::PoolTls) -> Result<PoolTls> {
  let what = format!("{what}: tls");
  let name = match tls.name {
    None => None,
    Some(name) => match check_host(&name) {
      Some(HostPattern::Exact(name)) => Some(name),
      _ => return wrong(format!("{what}: {name:?} is not the name of a server")),
    },
  };
  let checks = tls.authorities.is_some()
    || !tls.names.is_empty()
    || name.is_some()
    || tls.post_quantum_certificates;
  if !tls.verify && checks {
    return wrong(format!(
      "{what}: with verify = false, name, authorities and post_quantum_certificates would do nothing"
    ));
  }
  Ok(PoolTls {
    name,
    names: check_names_in_certificate(&what, tls.names)?,
    authorities: tls.authorities.map(PathBuf::from),
    verify: tls.verify,
    client: match (tls.certificate, tls.key) {
      (None, None) => None,
      (Some(certificate), Some(key)) => Some((certificate.into(), key.into())),
      _ => return wrong(format!("{what}: certificate and key belong together")),
    },
    min_version: check_version(&what, &tls.min_version)?,
    post_quantum: check_post_quantum(&what, &tls.post_quantum, &tls.min_version)?,
    post_quantum_certificates: tls.post_quantum_certificates,
    alpn: check_alpn(&what, tls.alpn)?,
    start: check_start(&what, tls.start_tls.as_deref())?,
  })
}

/// Hosts, also with a star, or addresses such as `spiffe://cluster.local/ns/shop`.
fn check_names_in_certificate(what: &str, names: Vec<String>) -> Result<Vec<String>> {
  let is_good = |name: &String| {
    name
      .parse::<http::Uri>()
      .is_ok_and(|uri| uri.scheme().is_some())
  };
  match names
    .iter()
    .find(|name| check_host(name).is_none() && !is_good(name))
  {
    None => Ok(names),
    Some(name) => wrong(format!("{what}: {name:?} is not a name in a certificate")),
  }
}

/// The names of protocols inside TLS.
pub fn check_alpn(what: &str, names: Vec<String>) -> Result<Vec<String>> {
  let is_good = |name: &String| (1..=255).contains(&name.len());
  if names.iter().all(is_good) {
    Ok(names)
  } else {
    wrong(format!("{what}: a name in alpn has 1 to 255 bytes"))
  }
}

pub fn check_source(what: &str, source: Option<file::OneOrMany>) -> Result<Source> {
  let Some(file::OneOrMany(names)) = source else {
    return Ok(Source::System);
  };
  if names == ["client"] {
    return Ok(Source::Client);
  }
  let addresses = names.iter().map(|name| name.parse());
  match addresses.collect::<std::result::Result<Vec<_>, _>>() {
    Ok(addresses) if !addresses.is_empty() => Ok(Source::Own(addresses)),
    _ => wrong(format!(
      "{what}: source is an address of this computer such as 10.0.0.7, several, or client"
    )),
  }
}

fn check_pool(pool: file::Pool, connect_timeout: Duration) -> Result<Pool> {
  let name = check_name("pool", &pool.name)?;
  let what = format!("pool {name}");
  if pool.servers.is_empty() {
    return wrong(format!("{what}: it needs at least one server"));
  }
  if pool.servers.len() > MOST_SERVERS {
    return wrong(format!("{what}: it has at most {MOST_SERVERS} servers"));
  }
  let mut servers: Vec<Server> = Vec::new();
  for server in pool.servers {
    let server = check_server(&what, server)?;
    if servers.iter().any(|other| other.address == server.address) {
      return wrong(format!("{what}: {} is there twice", server.address));
    }
    servers.push(server);
  }
  let balance = check_balance(&what, &pool.balance, pool.hash.as_deref())?;
  let retry = Retry {
    attempts: above_zero(&format!("{what}: attempts"), pool.retry.attempts)?,
    within: seconds(
      &format!("{what}: within_seconds"),
      pool.retry.within_seconds,
    )?,
    percent: match pool.retry.percent {
      percent @ 0..=100 => percent,
      _ => return wrong(format!("{what}: retry percent is at most 100")),
    },
    again: pool.retry.again,
    pause: match pool.retry.pause_ms {
      pause @ 0..=10_000 => Duration::from_millis(u64::from(pause)),
      _ => return wrong(format!("{what}: pause_ms is at most 10000")),
    },
    statuses: pool
      .retry
      .statuses
      .iter()
      .map(|status| match StatusCode::from_u16(*status) {
        Ok(status) if status.is_server_error() || status.is_client_error() => Ok(status),
        _ => wrong(format!("{what}: retry only on 400 to 599, not {status}")),
      })
      .collect::<Result<_>>()?,
  };
  if retry.attempts > MOST_ATTEMPTS {
    return wrong(format!("{what}: at most {MOST_ATTEMPTS} attempts"));
  }
  let tls = pool.tls.map(|tls| check_pool_tls(&what, tls)).transpose()?;
  let http2 = pool.http2.unwrap_or(tls.is_some());
  let http3 = check_pool_http3(&what, &pool.http3)?;
  if http3 != PoolHttp3::Off {
    if tls.is_none() {
      return wrong(format!(
        "{what}: http3 needs a [pools.tls] table, because HTTP/3 is always encrypted"
      ));
    }
    if pool.send_proxy_protocol.is_some() {
      return wrong(format!(
        "{what}: the PROXY protocol doesn't exist for http3"
      ));
    }
  }
  if pool
    .health
    .as_ref()
    .is_some_and(|health| health.grpc.is_some())
    && !http2
    && http3 != PoolHttp3::Only
  {
    return wrong(format!(
      "{what}: a health check with grpc needs http2 = true"
    ));
  }
  let keep = match &pool.keep {
    None => Keep::default(),
    Some(_) if pool.fastcgi.is_some() => {
      return wrong(format!(
        "{what}: with fastcgi, connections stay open with its own keep"
      ));
    }
    Some(keep) if keep.connections > MOST_KEPT => {
      return wrong(format!("{what}: keep connections is at most {MOST_KEPT}"));
    }
    Some(keep) => Keep {
      connections: keep.connections as usize,
      idle: seconds(&format!("{what}: keep idle_seconds"), keep.idle_seconds)?,
    },
  };
  let pool = Pool {
    fastcgi: pool
      .fastcgi
      .map(|fastcgi| check_fastcgi(&what, fastcgi).map(Arc::new))
      .transpose()?,
    source: check_source(&what, pool.source)?,
    agent: pool
      .agent
      .map(|agent| check_agent(&what, &agent))
      .transpose()?,
    picker: pool
      .picker
      .map(|picker| check_picker(&what, &picker))
      .transpose()?,
    http2,
    http3,
    tls,
    servers,
    balance,
    sticky: pool
      .sticky
      .map(|sticky| check_sticky(&what, sticky))
      .transpose()?,
    health: pool
      .health
      .map(|health| check_health(&what, health))
      .transpose()?,
    passive: Passive {
      failures: pool.passive.failures,
      pause: seconds(
        &format!("{what}: pause_seconds"),
        pool.passive.pause_seconds,
      )?,
    },
    retry,
    queue: pool
      .queue
      .map(|queue| {
        Ok(Queue {
          length: count(&format!("{what}: queue length"), queue.length)?,
          timeout: seconds(
            &format!("{what}: queue timeout_seconds"),
            queue.timeout_seconds,
          )?,
        })
      })
      .transpose()?,
    adaptive: pool
      .adaptive
      .map(|adaptive| {
        let min = count(&format!("{what}: adaptive min"), adaptive.min)?;
        let max = count(&format!("{what}: adaptive max"), adaptive.max)?;
        if min > max {
          return wrong(format!("{what}: adaptive min is above max"));
        }
        Ok(Adaptive { min, max })
      })
      .transpose()?,
    failing: pool
      .failing
      .map(|failing| {
        if !(1..=99).contains(&failing.percent) {
          return wrong(format!("{what}: failing percent is from 1 to 99"));
        }
        Ok(Failing {
          percent: failing.percent,
          window: seconds(&format!("{what}: failing seconds"), failing.seconds)?,
          requests: above_zero(&format!("{what}: failing requests"), failing.requests)?,
        })
      })
      .transpose()?,
    slow_start: Duration::from_secs(u64::from(pool.slow_start_seconds)),
    min_available: count(&format!("{what}: min_available"), pool.min_available)?,
    send_proxy_protocol: match pool.send_proxy_protocol.as_deref() {
      None => None,
      Some("v1") => Some(ProxyProtocol::V1),
      Some("v2") => Some(ProxyProtocol::V2),
      Some(other) => {
        return wrong(format!(
          "{what}: send_proxy_protocol is v1 or v2, not {other:?}"
        ));
      }
    },
    resolve_every: seconds(&format!("{what}: resolve_seconds"), pool.resolve_seconds)?,
    connect_timeout: match pool.connect_timeout_seconds {
      None => connect_timeout,
      Some(value) => seconds(&format!("{what}: connect_timeout_seconds"), value)?,
    },
    keep,
    name,
  };
  check_kind(&what, &pool)?;
  Ok(pool)
}

fn check_compression(server: &Name, compression: file::Compression) -> Result<Compression> {
  let what = format!("virtual server {server}: compression");
  let mut codings = Vec::new();
  for name in &compression.codings {
    match Coding::parse(name) {
      Some(coding) if !codings.contains(&coding) => codings.push(coding),
      Some(_) => return wrong(format!("{what}: {name:?} is there twice")),
      None => return wrong(format!("{what}: {name:?} is not gzip, br or zstd")),
    }
  }
  let levels = &compression.levels;
  for (coding, level, allowed) in [
    (Coding::Zstd, levels.zstd, 1..=19),
    (Coding::Brotli, levels.br, 0..=11),
    (Coding::Gzip, levels.gzip, 1..=9),
  ] {
    if !allowed.contains(&level) {
      let (name, first, last) = (coding.name(), allowed.start(), allowed.end());
      return wrong(format!(
        "{what}: the level of {name} is {level}, but it goes from {first} to {last}"
      ));
    }
  }
  let types: Vec<String> = compression
    .types
    .iter()
    .map(|kind| kind.to_ascii_lowercase())
    .collect();
  if let Some(kind) = types.iter().find(|kind| !kind.contains('/')) {
    return wrong(format!("{what}: {kind:?} is no type such as text/html"));
  }
  Ok(Compression {
    codings,
    levels: Levels {
      zstd: levels.zstd,
      brotli: levels.br,
      gzip: levels.gzip,
    },
    min_bytes: compression.min_bytes,
    types,
    private: compression.private,
    unpack: compression.unpack,
  })
}

fn check_server(what: &str, server: file::TextOr<file::Server>) -> Result<Server> {
  let server = match server {
    file::TextOr::Table(server) => server,
    file::TextOr::Text(address) => file::Server {
      address,
      weight: 1,
      group: 0,
      connections: None,
      state: "enabled".to_owned(),
    },
  };
  let text = &server.address;
  let address = match text.strip_prefix("unix:") {
    Some(path) => match UnixSocket::new(path) {
      Some(socket) => ServerName::Unix(socket),
      None => {
        return wrong(format!(
          "{what}: {text:?} needs a whole path of at most 103 characters, such as unix:/run/app.sock"
        ));
      }
    },
    None => match text.to_ascii_lowercase().parse::<Authority>() {
      Ok(address) if address.port_u16().is_some_and(|port| port > 0) && !text.contains('@') => {
        ServerName::Host(address)
      }
      _ => return wrong(format!("{what}: {text:?} is not a server, write host:port")),
    },
  };
  let what = format!("{what}: {address}");
  if !(1..=LARGEST_WEIGHT).contains(&server.weight) {
    return wrong(format!("{what}: weight is from 1 to {LARGEST_WEIGHT}"));
  }
  Ok(Server {
    weight: server.weight,
    group: server.group,
    connections: server
      .connections
      .map(|most| count(&format!("{what}: connections"), most))
      .transpose()?,
    state: match server.state.as_str() {
      "enabled" => ServerState::Enabled,
      "drain" => ServerState::Drain,
      "offline" => ServerState::Offline,
      other => {
        return wrong(format!(
          "{what}: state is enabled, drain or offline, not {other:?}"
        ));
      }
    },
    address,
  })
}

fn check_balance(what: &str, balance: &str, hash: Option<&str>) -> Result<Balance> {
  let balance = match (balance, hash) {
    ("hash", Some(text)) if text.contains('$') => {
      let text = Template::parse(text).or_else(|error| wrong(format!("{what}: hash: {error}")))?;
      if text.uses_found() || text.fields().next().is_none() {
        return wrong(format!(
          "{what}: hash needs a value of the request in it, such as ${{host}}"
        ));
      }
      Balance::HashText(text)
    }
    ("hash", Some(key)) => Balance::Hash(check_key(what, key).or_else(|_| {
      wrong(format!(
        "{what}: {key:?} is no hash, write client, path, header:name, cookie:name or a text with \
         values such as ${{host}}${{path}}"
      ))
    })?),
    ("hash", None) => {
      return wrong(format!(
        "{what}: balance = \"hash\" needs hash = \"client\", \"path\", \"header:name\", \
         \"cookie:name\" or a text with values such as \"${{host}}${{path}}\""
      ));
    }
    (_, Some(_)) => return wrong(format!("{what}: hash needs balance = \"hash\"")),
    ("round-robin", None) => Balance::RoundRobin,
    ("least-connections", None) => Balance::LeastConnections,
    ("least-time", None) => Balance::LeastTime,
    ("random", None) => Balance::Random,
    (other, None) => {
      return wrong(format!(
        "{what}: balance is round-robin, least-connections, least-time, random or hash, not \
         {other:?}"
      ));
    }
  };
  Ok(balance)
}

fn check_key(what: &str, text: &str) -> Result<Key> {
  match text.split_once(':') {
    None if text == "client" => return Ok(Key::Client),
    None if text == "path" => return Ok(Key::Path),
    Some(("header", name)) => {
      if let Ok(name) = name.parse::<HeaderName>() {
        return Ok(Key::Header(name));
      }
    }
    Some(("cookie", name)) if is_cookie_name(name) => return Ok(Key::Cookie(name.to_owned())),
    _ => {}
  }
  wrong(format!(
    "{what}: {text:?} is not a key, write client, path, header:name or cookie:name"
  ))
}

fn is_cookie_name(name: &str) -> bool {
  !name.is_empty()
    && name
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn check_sticky(what: &str, sticky: file::Sticky) -> Result<Sticky> {
  let by = match (sticky.by.as_str(), sticky.cookie) {
    ("own-cookie", name) => {
      let name = name.unwrap_or_else(|| "limentin".to_owned());
      if !is_cookie_name(&name) {
        return wrong(format!("{what}: {name:?} can't be the name of a cookie"));
      }
      StickyBy::OwnCookie(name)
    }
    (_, Some(_)) => return wrong(format!("{what}: cookie is only for by = \"own-cookie\"")),
    (key, None) => StickyBy::Table {
      key: check_key(what, key)?,
      entries: count(&format!("{what}: sticky entries"), sticky.entries)?,
    },
  };
  let lifetime = match (&by, sticky.seconds) {
    (_, Some(value)) => Some(seconds(&format!("{what}: sticky seconds"), value)?),
    (StickyBy::OwnCookie(_), None) => None,
    (StickyBy::Table { .. }, None) => Some(Duration::from_secs(1800)),
  };
  Ok(Sticky {
    by,
    lifetime,
    refuse_when_down: sticky.refuse_when_down,
  })
}

fn check_virtual_server(server: file::VirtualServer, known: &Names) -> Result<VirtualServer> {
  let name = check_name("virtual server", &server.name)?;
  let what = format!("virtual server {name}");
  let listen = check_listen(&what, &server.listen.0)?;
  let hosts = check_hosts(&what, &server.hosts)?;
  let Ok(status) = StatusCode::from_u16(server.unavailable.status) else {
    return wrong(format!(
      "virtual server {name}: {} is not a status",
      server.unavailable.status
    ));
  };
  if status.as_u16() < 200 {
    return wrong(format!("virtual server {name}: {status} is not an answer"));
  }
  Ok(VirtualServer {
    routes: check_routes(&name, server.routes, known)?,
    rules: known.rules(
      &format!("virtual server {name}"),
      &server.policies,
      server.rules,
    )?,
    compression: server
      .compression
      .map(|compression| check_compression(&name, compression))
      .transpose()?,
    visitor_cookie: match server.visitor_cookie {
      Some(cookie) if !is_cookie_name(&cookie) => {
        return wrong(format!(
          "virtual server {name}: {cookie:?} can't name a cookie"
        ));
      }
      cookie => cookie,
    },
    default_on: check_default(&what, &server.default_on.0, &listen, &hosts)?,
    listen,
    enabled: server.enabled,
    hosts,
    concurrent_requests: server
      .concurrent_requests
      .map(|most| count(&format!("virtual server {name}: concurrent_requests"), most))
      .transpose()?,
    requests_per_second: server
      .requests_per_second
      .map(|most| above_zero(&format!("virtual server {name}: requests_per_second"), most))
      .transpose()?,
    unavailable: Unavailable {
      status,
      text: server.unavailable.text,
    },
    name,
  })
}

fn check_routes(server: &Name, written: Vec<file::Route>, known: &Names) -> Result<Vec<Route>> {
  if written.is_empty() {
    return wrong(format!(
      "virtual server {server}: it needs at least one route"
    ));
  }
  let (mut paths, mut names) = (HashSet::new(), HashSet::new());
  let mut routes = Vec::new();
  for route in written {
    let pool = match &route.pool {
      None => None,
      Some(pool) => Some(check_name("pool", pool)?),
    };
    if let Some(pool) = pool.as_ref().filter(|pool| !known.pools.contains(*pool)) {
      return wrong(format!(
        "virtual server {server}: there is no pool named {pool}"
      ));
    }
    let fits = check_fits(server, &route)?;
    let name = check_route_name(&route)?;
    let path = match (&fits, &name) {
      (Fits::Nothing, Some(name)) => name.to_string(),
      _ => fits.to_string(),
    };
    if !matches!(fits, Fits::Nothing)
      && !paths.insert((matches!(fits, Fits::Exact(_)), path.clone()))
    {
      return wrong(format!(
        "virtual server {server}: two routes have the path {path}"
      ));
    }
    if let Some(name) = &name
      && !names.insert(name.clone())
    {
      return wrong(format!(
        "virtual server {server}: two routes have the name {name}"
      ));
    }
    let place = format!("virtual server {server}: route {path}");
    let rules = known.rules(&place, &route.policies, route.rules)?;
    let answers = |rule: &Rule| {
      let mut actions = rule.actions.iter();
      rule.when.is_none()
        && actions.any(|action| {
          matches!(
            action,
            Action::Pool(_)
              | Action::Redirect(..)
              | Action::Answer(_)
              | Action::Fetch(_)
              | Action::GoTo(_)
              | Action::Refuse
          )
        })
    };
    let files = route.files.map(|files| check_files(known, &place, files));
    let files = files.transpose()?;
    if pool.is_some()
      && files
        .as_ref()
        .is_some_and(|files| files.otherwise.is_some())
    {
      return wrong(format!(
        "{place}: what isn't in files goes to the pool or to otherwise, not to both"
      ));
    }
    let ways = [&route.mqtt, &route.ai, &route.mcp, &route.dns];
    let ways = ways.iter().filter(|way| way.is_some()).count() + usize::from(route.admin);
    if ways > 1 {
      return wrong(format!(
        "{place}: it can have only one of mqtt, ai, mcp, dns and admin"
      ));
    }
    let has_way = pool.is_some() || files.is_some() || ways > 0;
    if !has_way && !rules.iter().any(answers) {
      return wrong(format!(
        "{place}: it needs a pool, files, or a rule without a condition that gives the answer"
      ));
    }
    routes.push(Route {
      rules,
      path,
      fits,
      before_matches: route.before_matches,
      internal: route.internal,
      name,
      pool,
      files,
      strip_prefix: route.strip_prefix,
      idle: route
        .idle_seconds
        .map(|value| seconds(&format!("virtual server {server}: idle_seconds"), value))
        .transpose()?,
      max_request: route.max_request_bytes.filter(|most| *most > 0),
      compression: route.compression,
      buffer: Buffering {
        request: usize::try_from(route.buffer.request_bytes).unwrap_or(usize::MAX),
        answer: usize::try_from(route.buffer.answer_bytes).unwrap_or(usize::MAX),
        answer_on_disk: route.buffer.answer_disk_bytes,
      },
      webtransport: check_webtransport(&place, &route.webtransport)?,
      webrtc: match &route.webrtc {
        None => None,
        Some(name) => Some(check_name("webrtc", name)?),
      },
      mqtt: match &route.mqtt {
        None => None,
        Some(name) => Some(check_name("mqtt", name)?),
      },
      ai: match &route.ai {
        None => None,
        Some(name) => Some(check_name("ai", name)?),
      },
      mcp: match &route.mcp {
        None => None,
        Some(name) => Some(check_name("mcp", name)?),
      },
      dns: match &route.dns {
        None => None,
        Some(name) => Some(check_name("dns", name)?),
      },
      admin: route.admin,
    });
  }
  Ok(routes)
}

fn check_default(
  what: &str,
  texts: &[String],
  listen: &[SocketAddr],
  hosts: &[HostPattern],
) -> Result<Vec<SocketAddr>> {
  if texts.is_empty() {
    return Ok(Vec::new());
  }
  if hosts.is_empty() {
    return wrong(format!(
      "{what}: without hosts it takes every host anyway, so leave out default_on"
    ));
  }
  let addresses = check_listen(&format!("{what}: default_on"), texts)?;
  match addresses.iter().find(|one| !listen.contains(one)) {
    Some(other) => wrong(format!("{what}: default_on: it doesn't listen on {other}")),
    None => Ok(addresses),
  }
}

pub fn check_hosts(what: &str, texts: &[String]) -> Result<Vec<HostPattern>> {
  let mut hosts = Vec::new();
  for host in texts {
    let Some(pattern) = check_host(host) else {
      return wrong(format!(
        "{what}: {host:?} is not a host, write example.com or *.example.com, without a port"
      ));
    };
    hosts.push(pattern);
  }
  Ok(hosts)
}

pub fn check_host(text: &str) -> Option<HostPattern> {
  let text = text.to_ascii_lowercase();
  let (below, name) = match text.strip_prefix("*.") {
    Some(name) => (true, name),
    None => (false, text.as_str()),
  };
  let label = |label: &str| {
    !label.is_empty()
      && label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
  };
  let is_ipv6 = !below
    && name
      .strip_prefix('[')
      .and_then(|rest| rest.strip_suffix(']'))
      .is_some_and(|address| address.parse::<std::net::Ipv6Addr>().is_ok());
  if !is_ipv6 && !name.split('.').all(label) {
    return None;
  }
  Some(if below {
    HostPattern::Below(format!(".{name}"))
  } else {
    HostPattern::Exact(text)
  })
}

pub fn check_path(server: &Name, text: &str) -> Result<String> {
  let plain = |b: u8| b.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&b);
  let segments_fine = !text
    .split('/')
    .any(|segment| segment == "." || segment == "..");
  // Requests are compared after they were cleaned up, so only that way of writing ever fits.
  let mut pieces = text.split('%');
  let plain_start = pieces.next().is_some_and(|piece| piece.bytes().all(plain));
  let encoded = pieces.all(|piece| {
    let code = piece
      .get(..2)
      .filter(|code| code.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')));
    let byte = code.and_then(|code| u8::from_str_radix(code, 16).ok());
    let needs_it = |b: u8| b != 0 && !b.is_ascii_alphanumeric() && !b"-._~".contains(&b);
    byte.is_some_and(needs_it) && piece.bytes().skip(2).all(plain)
  });
  let is_fine = plain_start && encoded && segments_fine;
  if !text.starts_with('/') || text.contains("//") || !is_fine {
    return wrong(format!(
      "virtual server {server}: {text:?} is not a path, write for example /api or /a%20b, without \
       ? or .."
    ));
  }
  if text == "/" {
    return Ok(text.to_owned());
  }
  // `/api` and `/api/` mean the same.
  Ok(text.trim_end_matches('/').to_owned())
}

fn check_limits(limits: &file::Limits) -> Result<Limits> {
  let seconds = |name: &str, value: u32| seconds(&format!("limits: {name}"), value);
  Ok(Limits {
    threads: match limits.threads {
      None => None,
      Some(threads @ 1..=MOST_THREADS) => Some(threads as usize),
      Some(_) => return wrong(format!("limits: threads is from 1 to {MOST_THREADS}")),
    },
    connections: count("limits: connections", limits.connections)?,
    udp_sessions: count("limits: udp_sessions", limits.udp_sessions)?,
    buffer_folder: limits.buffer_folder.clone().into(),
    inspect_bytes: count("limits: inspect_bytes", limits.inspect_bytes)?,
    header_timeout: seconds("header_timeout_seconds", limits.header_timeout_seconds)?,
    connect_timeout: seconds("connect_timeout_seconds", limits.connect_timeout_seconds)?,
    idle_timeout: seconds("idle_timeout_seconds", limits.idle_timeout_seconds)?,
    shutdown_timeout: seconds("shutdown_timeout_seconds", limits.shutdown_timeout_seconds)?,
  })
}

#[cfg(test)]
mod tests {

  use super::*;

  const GOOD: &str = r#"
    [[virtual_servers]]
    name = "web"
    listen = "127.0.0.1:8080"
    hosts = ["Example.com", "*.example.com"]
    routes = [{ path = "/api/", pool = "app", strip_prefix = true }, { path = "/", pool = "app" }]

    [[pools]]
    name = "app"
    servers = ["127.0.0.1:9000", "app.internal:9000"]
  "#;

  /// The good config with one change must be refused, with these words in the message.
  fn refused(from: &str, to: &str, words: &str) {
    assert!(GOOD.contains(from), "{from:?} is not in the good config");
    let error = Config::parse(&GOOD.replace(from, to))
      .expect_err("a refusal")
      .to_string();
    assert!(error.contains(words), "{error:?} doesn't say {words:?}");
  }

  #[test]
  fn a_config_without_anything_needs_a_way_to_add_it() {
    let error = Config::parse_for("", "a").expect_err("nobody could ever use it");
    assert!(error.to_string().contains("[admin] socket"), "{error}");
    Config::parse_for("admin = { socket = \"/tmp/a.sock\" }", "a").expect("a good start");
  }

  #[test]
  fn reads_a_good_config() {
    let config = Config::parse(GOOD).expect("a good config");
    let server = &config.virtual_servers[0];
    assert_eq!(
      server.hosts,
      [
        HostPattern::Exact("example.com".into()),
        HostPattern::Below(".example.com".into())
      ]
    );
    assert_eq!(server.routes[0].path, "/api");
    assert_eq!(config.pools[0].servers.len(), 2);
    assert_eq!(config.limits.connections, 10_000);
  }

  #[test]
  fn refuses_what_it_does_not_know() {
    refused("strip_prefix", "strip_prefx", "strip_prefx");
  }

  #[test]
  fn refuses_a_route_to_no_pool() {
    refused("name = \"app\"", "name = \"other\"", "no pool named app");
  }

  #[test]
  fn refuses_servers_without_a_port_or_with_a_user() {
    refused("app.internal:9000", "app.internal", "write host:port");
    refused(
      "app.internal:9000",
      "me@app.internal:9000",
      "write host:port",
    );
    refused(
      "[\"127.0.0.1:9000\", \"app.internal:9000\"]",
      "[]",
      "at least one server",
    );
  }

  #[test]
  fn refuses_bad_hosts() {
    refused("Example.com", "example.com:80", "is not a host");
    refused("Example.com", "a.*.com", "is not a host");
    refused("Example.com", "", "is not a host");
  }

  #[test]
  fn refuses_the_same_host_twice() {
    refused(
      "\"*.example.com\"",
      "\"EXAMPLE.com\"",
      "already has one of its hosts",
    );
  }

  #[test]
  fn refuses_paths_that_requests_can_not_have() {
    for path in ["api", "/a/../b", "/a%2fb", "/a?b", "//a"] {
      refused("/api/", path, "is not a path");
    }
  }

  #[test]
  fn refuses_the_same_path_twice() {
    refused("path = \"/\"", "path = \"/api\"", "two routes");
  }

  #[test]
  fn refuses_limits_of_zero() {
    let text = format!("{GOOD}\n[limits]\nidle_timeout_seconds = 0");
    let error = Config::parse(&text).expect_err("a refusal").to_string();
    assert_eq!(error, "limits: idle_timeout_seconds must be above 0");
  }

  const FULL: &str = r#"
    trusted_proxies = ["10.0.0.0/8"]

    [[virtual_servers]]
    name = "web"
    listen = ["127.0.0.1:80", "[::1]:80"]
    concurrent_requests = 5
    requests_per_second = 9
    unavailable = { status = 502, text = "back soon" }
    routes = [{ path = "/", pool = "app" }]

    [[virtual_servers]]
    name = "off"
    enabled = false
    listen = "127.0.0.1:80"
    routes = [{ path = "/", pool = "app" }]

    [[listeners]]
    address = "127.0.0.1:80"
    proxy_protocol = true

    [[pools]]
    name = "app"
    balance = "hash"
    hash = "header:X-User"
    sticky = { by = "cookie:SESSION", seconds = 60 }
    health = { path = "/up?x=1", host = "app", statuses = "200" }
    retry = { attempts = 3, within_seconds = 2, statuses = [503] }
    queue = { length = 10, timeout_seconds = 1 }
    send_proxy_protocol = "v2"
    servers = [
      "a:1",
      { address = "b:1", weight = 3, group = 1, connections = 9, state = "drain" },
    ]
  "#;

  #[test]
  fn reads_every_option_of_step_2() {
    let config = Config::parse(FULL).expect("a good config");
    let pool = &config.pools[0];
    assert_eq!(
      pool.balance,
      Balance::Hash(Key::Header(HeaderName::from_static("x-user")))
    );
    assert_eq!(pool.servers[0].weight, 1);
    let second = &pool.servers[1];
    assert_eq!((second.weight, second.group), (3, 1));
    assert_eq!(second.state, ServerState::Drain);
    let health = pool.health.as_ref().expect("a check");
    let crate::Check::Http(request) = &health.check else {
      panic!("no request: {health:?}");
    };
    assert_eq!(request.statuses, (200, 200));
    // The first has its options, the second address the usual ones.
    assert_eq!(config.listeners.len(), 2);
    assert!(config.listeners[0].proxy_protocol && !config.listeners[1].proxy_protocol);
  }

  #[test]
  fn a_pool_says_how_it_connects_or_does_it_as_all_others() {
    let servers = "servers = [\"127.0.0.1:9000\", \"app.internal:9000\"]";
    let own = "connect_timeout_seconds = 2\nkeep = { connections = 0, idle_seconds = 5 }\n";
    let with = GOOD.replace(servers, &format!("{own}{servers}"));
    let limits = "[limits]\nconnect_timeout_seconds = 9\nthreads = 3\n";
    let pool = |text: &str| Config::parse(text).expect("a good config").pools.remove(0);
    let (plain, set) = (
      pool(&format!("{GOOD}\n{limits}")),
      pool(&format!("{with}\n{limits}")),
    );
    assert_eq!(plain.connect_timeout.as_secs(), 9);
    assert_eq!(
      (plain.keep.connections, plain.keep.idle.as_secs()),
      (256, 30)
    );
    assert_eq!(set.connect_timeout.as_secs(), 2);
    assert_eq!((set.keep.connections, set.keep.idle.as_secs()), (0, 5));
    let threads = |text: &str| Config::parse(text).expect("a good config").limits.threads;
    assert_eq!(threads(GOOD), None);
    assert_eq!(threads(&format!("{GOOD}\n{limits}")), Some(3));
    let some = "name = \"app\"\n";
    for (more, words) in [
      ("connect_timeout_seconds = 0", "must be above 0"),
      ("keep = { connections = 10001 }", "at most 10000"),
      ("keep = { idle_seconds = 0 }", "must be above 0"),
      (
        "fastcgi = { folder = \"/srv\" }\nkeep = {}",
        "with its own keep",
      ),
    ] {
      refused(some, &format!("{some}{more}\n"), words);
    }
    for threads in [0, 1025] {
      let text = format!("{GOOD}\n[limits]\nthreads = {threads}");
      let error = Config::parse(&text).expect_err("a refusal").to_string();
      assert_eq!(error, "limits: threads is from 1 to 1024");
    }
  }

  #[test]
  fn a_hash_can_be_made_of_what_a_request_says() {
    let some = "name = \"app\"\n";
    let with = |hash: &str| format!("{some}balance = \"hash\"\nhash = \"{hash}\"\n");
    let config = Config::parse(&GOOD.replace(some, &with("${host}${query.id}")));
    let config = config.expect("a good config");
    let text = Template::parse("${host}${query.id}").expect("a text");
    assert_eq!(config.pools[0].balance, Balance::HashText(text));
    for (hash, words) in [
      ("$host", "after $ comes a value"),
      ("${nothing}", "there is no"),
      ("${1}", "needs a value of the request"),
      ("$$", "needs a value of the request"),
      ("${status}", "must be known when the request comes"),
      ("${json.id}", "must be known when the request comes"),
      ("${table.none}", "there is no table named none"),
      ("host", "is no hash"),
    ] {
      refused(some, &with(hash), words);
    }
    let traces = "[traces]\npool = \"app\"\n\n[[virtual_servers]]";
    let text = GOOD.replace(some, &with("${host}"));
    let text = text.replacen("[[virtual_servers]]", traces, 1);
    let error = Config::parse(&text).expect_err("a refusal").to_string();
    assert!(error.contains("traces sends its own"), "{error}");
  }

  #[test]
  fn refuses_options_that_make_no_sense() {
    for (from, to, words) in [
      ("[\"10.0.0.0/8\"]", "[]", "needs trusted_proxies"),
      ("10.0.0.0/8", "10.0.0.1/8", "is not a network"),
      (
        "enabled = false",
        "enabled = true",
        "already has one of its hosts",
      ),
      (
        "address = \"127.0.0.1:80\"",
        "address = \"127.0.0.1:81\"",
        "nothing listens there",
      ),
      ("header:X-User", "header:", "is no hash"),
      ("hash = \"header:X-User\"", "", "needs hash ="),
      ("balance = \"hash\"", "", "hash needs balance"),
      (
        "balance = \"hash\"",
        "balance = \"best\"",
        "hash needs balance",
      ),
      ("weight = 3", "weight = 0", "weight is from 1"),
      ("weight = 3", "wieght = 3", "wieght"),
      ("state = \"drain\"", "state = \"gone\"", "not \"gone\""),
      ("\"a:1\"", "\"B:1\"", "b:1 is there twice"),
      (
        "statuses = \"200\"",
        "statuses = \"399-200\"",
        "statuses is",
      ),
      ("[503]", "[200]", "retry only on"),
      ("attempts = 3", "attempts = 999", "at most 100 attempts"),
      ("path = \"/up?x=1\", ", "", "need a path"),
      ("\"v2\"", "\"v3\"", "v1 or v2"),
      ("status = 502", "status = 100", "is not an answer"),
      (
        "[\"127.0.0.1:80\", \"[::1]:80\"]",
        "[]",
        "at least one address",
      ),
    ] {
      assert!(FULL.contains(from), "{from:?} is not in the full config");
      let error = Config::parse(&FULL.replace(from, to))
        .expect_err(to)
        .to_string();
      assert!(error.contains(words), "{error:?} doesn't say {words:?}");
    }
  }

  #[test]
  fn a_listener_takes_known_certificates_and_offers_http2() {
    const TLS: &str = r#"
      [[certificates]]
      name = "a"
      certificate = "a.pem"
      key = "a.key"
      [[certificates]]
      name = "unused"
      certificate = "b.pem"
      key = "b.key"
      [[listeners]]
      address = "127.0.0.1:8080"
      tls = { certificates = ["a"], min_version = "1.3" }
    "#;
    let parse = |tls: &str| Config::parse(&format!("{GOOD}{tls}"));
    let config = parse(TLS).expect("a good config");
    assert!(config.listeners.iter().all(|listener| listener.http2));
    assert_eq!(config.certificates.len(), 1);
    for (from, to, words) in [
      ("[\"a\"]", "[\"c\"]", "no certificate named c"),
      (
        "\"1.3\"",
        "\"1.2\", post_quantum = \"required\"",
        "needs min_version",
      ),
      ("[\"a\"]", "[]", "at least one certificate"),
      ("\"1.3\"", "\"1.1\"", "1.2 or 1.3"),
      ("\"unused\"", "\"a\"", "two certificates"),
    ] {
      let error = parse(&TLS.replace(from, to)).expect_err(words).to_string();
      assert!(error.contains(words), "{error}");
    }
  }

  #[test]
  fn automatic_certificates_need_an_authority() {
    const AUTOMATIC: &str = r#"
      [acme]
      folder = "/f"
      terms_agreed = true
      [[certificates]]
      name = "a"
      hosts = ["A.com"]
      [[listeners]]
      address = "127.0.0.1:8080"
      tls = { certificates = ["a"] }
    "#;
    let parse = |text: &str| Config::parse(&format!("{GOOD}{text}"));
    let config = parse(AUTOMATIC).expect("a good config");
    let certificate = config.certificates.first().expect("one");
    assert_eq!(certificate.automatic, ["a.com"]);
    assert_eq!(certificate.chain, PathBuf::from("/f/a.pem"));
    for (from, to, words) in [
      ("\"A.com\"", "\"*.a.com\"", "dns_command"),
      ("\"A.com\"", "\"localhost\"", "public host"),
      ("terms_agreed = true", "terms_agreed = false", "terms"),
      ("hosts = [\"A.com\"]", "", "write certificate and key"),
      (
        "hosts = [\"A.com\"]",
        "hosts = [\"A.com\"]\nkey = \"k\"",
        "write certificate and key",
      ),
      (
        "[acme]\n      folder = \"/f\"\n      terms_agreed = true",
        "",
        "[acme] table",
      ),
    ] {
      assert!(AUTOMATIC.contains(from), "{from}");
      let error = parse(&AUTOMATIC.replace(from, to))
        .expect_err(words)
        .to_string();
      assert!(error.contains(words), "{error}");
    }
  }

  const RULES: &str = r#"
    [[virtual_servers]]
    name = "web"
    listen = "127.0.0.1:8080"
    policies = ["common"]
    rules = [
      { when = 'path ~ "^/old/(.*)$"', redirect = "https://${host}/new/${1}" },
      { when = 'split.canary == "new"', pool = "test" },
      { when = 'status >= 500', answer = { status = 503, text = "sorry ${request_id}" } },
    ]
    [[virtual_servers.routes]]
    path = "/"
    pool = "app"
    [[virtual_servers.routes]]
    path = "/health"
    rules = [{ answer = { status = 200, text = "ok" } }]

    [[policies]]
    name = "common"
    rules = [
      { limit = "each", headers = { set = { X-Region = "${table.regions}" }, remove = ["x-debug"] } },
      { when = 'json.model == "big"', pool = "test" },
      { when = 'status == 401', count = "logins" },
    ]
    [[tables]]
    name = "regions"
    by = "${client}"
    kind = "network"
    entries = { "10.0.0.0/8" = "inside" }
    [[splits]]
    name = "canary"
    by = "${client}"
    parts = [{ value = "new", percent = 2.5 }, { value = "old", percent = 97.5 }]
    [[counters]]
    name = "logins"
    by = "${client}"
    seconds = 60
    [[limiters]]
    name = "each"
    by = "${client}"
    requests = 10

    [[pools]]
    name = "app"
    servers = ["127.0.0.1:9000"]
    [[pools]]
    name = "test"
    servers = ["127.0.0.1:9001"]
  "#;

  #[test]
  fn reads_rules_and_puts_policies_first() {
    let config = Config::parse(RULES).unwrap_or_else(|error| panic!("{error}"));
    let server = config.virtual_servers.first().expect("one");
    let places: Vec<&str> = server
      .rules
      .iter()
      .map(|rule| rule.place.as_str())
      .collect();
    assert_eq!(places[0], "policy common: rule 1");
    assert_eq!(places[3], "virtual server web: rule 1");
    let moments: Vec<Moment> = server.rules.iter().map(|rule| rule.moment).collect();
    use Moment::{Answer, Body, Request};
    assert_eq!(moments, [Request, Body, Answer, Request, Request, Answer]);
    assert!(server.routes.iter().any(|route| route.pool.is_none()));
  }

  #[test]
  fn refuses_splits_and_paths_that_can_not_work() {
    let parse = |parts: &str, route: &str| {
      let text = format!(
        "[[virtual_servers]]\nname = \"v\"\nlisten = \"127.0.0.1:80\"\n\
         routes = [{{ path = \"/a\", pool = \"p\" }}, {{ pool = \"p\", {route} }}]\n\
         [[splits]]\nname = \"s\"\nby = \"${{random}}\"\nparts = [{parts}]\n\
         [[pools]]\nname = \"p\"\nservers = [\"127.0.0.1:1\"]"
      );
      Config::parse(&text).map_err(|error| error.to_string())
    };
    let (weights, exact) = ("{ value = 'a', weight = 7 }", "path = '/a', exact = true");
    assert!(parse(weights, exact).is_ok());
    assert!(parse(weights, "path = '/a%20b'").is_ok());
    for (parts, route, words) in [
      (
        "{ value = 'a', weight = 7 }, { value = 'b', percent = 100 }",
        exact,
        "every part",
      ),
      ("{ value = 'a' }", exact, "every part"),
      ("{ value = 'a', weight = 0 }", exact, "above 0"),
      ("{ value = 'a', percent = 99 }", exact, "100 percent"),
      (weights, "path = '/a'", "two routes"),
      (weights, "path = '/a%2'", "is not a path"),
      (weights, "path = '/%61'", "is not a path"),
      (
        weights,
        "path = '/a', exact = true, strip_prefix = true",
        "no sense",
      ),
    ] {
      let error = parse(parts, route).expect_err(words);
      assert!(error.contains(words), "{error}");
    }
  }

  #[test]
  fn refuses_rules_that_can_not_work() {
    for (from, to, words) in [
      (
        "pool = \"test\" },\n      { when = 'status >",
        "pool = \"none\" },\n      { when = 'status >",
        "no pool named none",
      ),
      (
        "limit = \"each\"",
        "limit = \"all\"",
        "no limiter named all",
      ),
      (
        "split.canary ==",
        "split.canery ==",
        "no split named canery",
      ),
      ("[\"common\"]", "[\"other\"]", "no policy named other"),
      ("count = \"logins\"", "limit = \"each\"", "too late"),
      (
        "redirect = \"https://${host}/new/${1}\"",
        "redirect = \"${status}\"",
        "isn't there yet",
      ),
      (
        "redirect = \"https://${host}/new/${1}\"",
        "rewrite = \"new\"",
        "start with a slash",
      ),
      ("x-debug", "transfer-encoding", "not for rules"),
      ("percent = 97.5", "percent = 97", "100 percent"),
      ("10.0.0.0/8", "10.0.0.0/99", "no network"),
      (
        "by = \"${client}\"\n    seconds",
        "by = \"${table.regions}\"\n    seconds",
        "can't use tables",
      ),
      (
        "by = \"${client}\"\n    requests",
        "by = \"${status}\"\n    requests",
        "when the request comes",
      ),
      (
        "rules = [{ answer = { status = 200, text = \"ok\" } }]",
        "",
        "needs a pool",
      ),
      (
        "status == 401",
        "status == 401 && json.a",
        "body of the request",
      ),
      (
        "pool = \"test\" },\n      { when = 'status ==",
        "},\n      { when = 'status ==",
        "does nothing",
      ),
    ] {
      assert!(RULES.contains(from), "{from}");
      let error = Config::parse(&RULES.replacen(from, to, 1))
        .expect_err(words)
        .to_string();
      assert!(error.contains(words), "{words}: {error}");
    }
  }
}
