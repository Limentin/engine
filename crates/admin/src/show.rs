//! The status as text, for people.

use std::fmt::Write;

use limentin_proxy::{
  AiStatus, CacheStatus, DnsStatus, ForwardProxyStatus, McpStatus, MqttStatus, ServerStatus,
  SiteStatus, Status, Sum, WebRtcStatus,
};
use limentin_share::ShareStatus;

use crate::words::ago;

pub fn text(status: &Status, version: u64, others: Option<&ShareStatus>) -> String {
  let mut out = format!("config {version}\n");
  if let Some(others) = others {
    let mut rows = vec![
      [
        "GATEWAY",
        "ADDRESS",
        "STATE",
        "SECONDS",
        "ROUND TRIP",
        "CONFIG",
      ]
      .map(str::to_owned)
      .to_vec(),
    ];
    let own = [&others.name, "", "this one", "", "", &version.to_string()];
    rows.push(own.map(str::to_owned).to_vec());
    for other in &others.others {
      let member = &other.member;
      let trip = member.round_trip_ms.filter(|_| member.is_here);
      rows.push(vec![
        member.name.clone(),
        member.address.clone(),
        if member.is_here { "here" } else { "gone" }.to_owned(),
        member.seconds.to_string(),
        trip.map_or_else(String::new, |trip| format!("{trip:.1} ms")),
        other
          .config
          .map_or_else(String::new, |number| number.to_string()),
      ]);
    }
    out.push('\n');
    table(&mut out, &rows);
  }
  let mut rows = vec![
    [
      "VIRTUAL SERVER",
      "PROTOCOL",
      "STATE",
      "ACTIVE",
      "REQUESTS",
      "REFUSED",
      "LISTENS ON",
    ]
    .map(str::to_owned)
    .to_vec(),
  ];
  for server in &status.virtual_servers {
    let listen: Vec<String> = server.listen.iter().map(ToString::to_string).collect();
    rows.push(vec![
      server.name.clone(),
      server.protocol.to_owned(),
      server.state.to_owned(),
      server.active.to_string(),
      server.requests.to_string(),
      server.refused.to_string(),
      listen.join(" "),
    ]);
  }
  out.push('\n');
  table(&mut out, &rows);

  if !status.certificates.is_empty() {
    let mut rows = vec![
      ["CERTIFICATE", "DAYS LEFT", "KEY", "HOSTS", "ISSUER"]
        .map(str::to_owned)
        .to_vec(),
    ];
    for certificate in &status.certificates {
      rows.push(vec![
        certificate.name.clone(),
        certificate.days_left.to_string(),
        certificate.key.clone(),
        certificate.hosts.join(" "),
        certificate.issuer.clone(),
      ]);
    }
    out.push('\n');
    table(&mut out, &rows);
  }
  let tls: Vec<(String, u64, u64, &str)> = status
    .tls
    .iter()
    .map(|one| {
      let http3 = if one.http3 { "yes" } else { "no" };
      let address = one.address.to_string();
      (address, one.connections, one.post_quantum, http3)
    })
    .chain(status.pools.iter().filter_map(|pool| {
      let tls = pool.tls.as_ref()?;
      Some((
        format!("to pool {}", pool.name),
        tls.connections,
        tls.post_quantum,
        "",
      ))
    }))
    .collect();
  if !tls.is_empty() {
    let mut rows = vec![
      ["TLS", "CONNECTIONS", "POST-QUANTUM", "HTTP/3"]
        .map(str::to_owned)
        .to_vec(),
    ];
    for (what, all, post_quantum, http3) in tls {
      rows.push(vec![
        what,
        all.to_string(),
        post_quantum.to_string(),
        http3.to_owned(),
      ]);
    }
    out.push('\n');
    table(&mut out, &rows);
  }

  calls(&mut out, &status.webrtc);
  caches(&mut out, &status.caches);
  if !status.sign_ins.is_empty() {
    let head = ["SIGN-IN", "PROVIDER", "SESSIONS"];
    let mut rows = vec![head.map(str::to_owned).to_vec()];
    for one in &status.sign_ins {
      let sessions = one.sessions.to_string();
      rows.push(vec![one.name.clone(), one.issuer.clone(), sessions]);
    }
    out.push('\n');
    table(&mut out, &rows);
  }

  if !status.filters.is_empty() {
    let head = [
      "FILTER", "MODE", "RULES", "CLEAN", "FOUND", "REFUSED", "UNREAD", "LATE",
    ];
    let mut rows = vec![head.map(str::to_owned).to_vec()];
    for one in &status.filters {
      let mut row = vec![one.name.clone(), one.mode.to_owned()];
      row.push((one.rules + one.operations).to_string());
      let counts = [one.clean, one.found, one.refused, one.unread, one.late];
      row.extend(counts.map(|count| count.to_string()));
      rows.push(row);
    }
    out.push('\n');
    table(&mut out, &rows);
  }

  proxies(&mut out, &status.forward_proxies);
  devices(&mut out, &status.mqtt);
  models(&mut out, &status.ai);
  tools(&mut out, &status.mcp);
  dns(&mut out, &status.dns);
  sites(&mut out, &status.sites);

  let mut rows = vec![
    [
      "POOL", "SERVER", "STATE", "GROUP", "WEIGHT", "ACTIVE", "REQUESTS", "FAILED", "MS", "WHY",
    ]
    .map(str::to_owned)
    .to_vec(),
  ];
  for pool in &status.pools {
    for server in &pool.servers {
      rows.push(vec![
        pool.name.clone(),
        server.address.clone(),
        server.state.to_owned(),
        server.group.to_string(),
        server.weight.to_string(),
        server.active.to_string(),
        server.requests.to_string(),
        server.failures.to_string(),
        format!("{:.1}", server.latency_ms),
        why(server),
      ]);
    }
  }
  out.push('\n');
  table(&mut out, &rows);
  out
}

/// How the forward proxies are used. The status in JSON also has the clients.
fn proxies(out: &mut String, all: &[ForwardProxyStatus]) {
  if all.is_empty() {
    return;
  }
  let head = ["PROXY", "TO", "CONNECTIONS", "RECEIVED", "SENT"];
  let mut rows = vec![head.map(str::to_owned).to_vec()];
  for proxy in all {
    for to in &proxy.destinations {
      let mut row = vec![proxy.name.clone(), to.listed_as.clone()];
      row.extend([to.connections, to.received, to.sent].map(|one| one.to_string()));
      rows.push(row);
    }
    for (why, count) in proxy.refused.iter().filter(|(_, count)| *count > 0) {
      let mut row = vec![proxy.name.clone(), format!("refused: {why}")];
      row.extend([count.to_string(), String::new(), String::new()]);
      rows.push(row);
    }
  }
  out.push('\n');
  table(out, &rows);
}

/// Connected devices by their groups, with what goes through.
fn devices(out: &mut String, all: &[MqttStatus]) {
  if all.is_empty() {
    return;
  }
  let head = [
    "MQTT",
    "GROUP",
    "DEVICES",
    "PUBLISHED",
    "DELIVERED",
    "REFUSED",
  ];
  let mut rows = vec![head.map(str::to_owned).to_vec()];
  for mqtt in all {
    for group in &mqtt.groups {
      let refused = group.refused_messages + group.refused_filters;
      let numbers = [group.active, group.published, group.delivered, refused];
      let mut row = vec![mqtt.name.clone(), group.name.clone()];
      row.extend(numbers.map(|one| one.to_string()));
      rows.push(row);
    }
    for (why, count) in &mqtt.refused {
      let mut row = vec![mqtt.name.clone(), format!("refused: {why}")];
      row.extend([count.to_string()]);
      row.extend(vec![String::new(); 3]);
      rows.push(row);
    }
  }
  out.push('\n');
  table(out, &rows);
}

/// Where the answers to DNS questions came from.
fn dns(out: &mut String, all: &[DnsStatus]) {
  if all.is_empty() {
    return;
  }
  let head = ["DNS", "ANSWERS FROM", "QUESTIONS"];
  let mut rows = vec![head.map(str::to_owned).to_vec()];
  for one in all {
    for (from, count) in &one.questions {
      let row = [&one.name, *from, &count.to_string()];
      rows.push(row.map(str::to_owned).to_vec());
    }
    if one.same_refused > 0 {
      let row = [
        &one.name,
        "refused: the same too often",
        &one.same_refused.to_string(),
      ];
      rows.push(row.map(str::to_owned).to_vec());
    }
  }
  out.push('\n');
  table(out, &rows);
}

fn sites(out: &mut String, all: &[SiteStatus]) {
  if all.is_empty() {
    return;
  }
  let mut rows = vec![["SITE", "STATE", "ADDRESSES"].map(str::to_owned).to_vec()];
  for site in all {
    let addresses: Vec<String> = site.addresses.iter().map(ToString::to_string).collect();
    let row = [&site.name, site.state, &addresses.join(" ")];
    rows.push(row.map(str::to_owned).to_vec());
  }
  out.push('\n');
  table(out, &rows);
}

fn models(out: &mut String, all: &[AiStatus]) {
  if all.is_empty() {
    return;
  }
  let head = [
    "AI", "MODEL", "PROVIDER", "TARGET", "ANSWERS", "FAILED", "READ", "CACHED", "WRITTEN", "COST",
  ];
  let mut rows = vec![head.map(str::to_owned).to_vec()];
  let mut servers = Vec::new();
  for ai in all {
    for one in &ai.models {
      let names = [&ai.name, &one.model, &one.provider, &one.target];
      let mut row = names.map(String::clone).to_vec();
      let numbers = [
        one.answers,
        one.failures,
        one.tokens_in,
        one.tokens_cached,
        one.tokens_out,
      ];
      row.extend(numbers.map(|one| one.to_string()));
      row.push(format!("{:.4}", one.cost));
      rows.push(row);
    }
    for (budget, count) in &ai.over_budget {
      let mut row = vec![ai.name.clone(), format!("over budget: {budget}")];
      row.extend(vec![String::new(); 3]);
      row.push(count.to_string());
      row.extend(vec![String::new(); 4]);
      rows.push(row);
    }
    for (provider, stations) in &ai.servers {
      for one in stations {
        let mut row = vec![ai.name.clone(), provider.clone(), one.address.clone()];
        let memory = format!("{:.0} %", one.memory * 100.0);
        row.extend([one.waiting.to_string(), one.running.to_string(), memory]);
        servers.push(row);
      }
    }
  }
  out.push('\n');
  table(out, &rows);
  if !servers.is_empty() {
    let head = ["AI", "PROVIDER", "SERVER", "WAITING", "RUNNING", "MEMORY"];
    servers.insert(0, head.map(str::to_owned).to_vec());
    out.push('\n');
    table(out, &servers);
  }
}

fn tools(out: &mut String, all: &[McpStatus]) {
  if all.is_empty() {
    return;
  }
  let mut rows = vec![
    ["MCP", "MESSAGES", "REFUSED CALLS"]
      .map(str::to_owned)
      .to_vec(),
  ];
  for one in all {
    let numbers = [one.messages, one.refused_calls].map(|one| one.to_string());
    rows.push([vec![one.name.clone()], numbers.to_vec()].concat());
  }
  out.push('\n');
  table(out, &rows);
}

fn caches(out: &mut String, all: &[CacheStatus]) {
  if all.is_empty() {
    return;
  }
  let head = [
    "CACHE",
    "ANSWERS",
    "MB",
    "ON DISK",
    "MB",
    "REQUESTS",
    "FROM CACHE",
  ];
  let mut rows = vec![head.map(str::to_owned).to_vec()];
  let megabytes = |bytes: u64| (bytes / 1024 / 1024).to_string();
  for one in all {
    let requests: u64 = one.requests.values().sum();
    let sent = ["miss", "expired", "pass"]
      .iter()
      .filter_map(|how| one.requests.get(how));
    let kept = requests - sent.sum::<u64>();
    rows.push(vec![
      one.name.clone(),
      one.size.entries.to_string(),
      megabytes(one.size.bytes),
      one.size.entries_on_disk.to_string(),
      megabytes(one.size.bytes_on_disk),
      requests.to_string(),
      format!("{}%", kept * 100 / requests.max(1)),
    ]);
  }
  out.push('\n');
  table(out, &rows);
}

fn calls(out: &mut String, all: &[WebRtcStatus]) {
  if all.is_empty() {
    return;
  }
  let head = [
    "WEBRTC",
    "LISTENS ON",
    "CALLS",
    "SO FAR",
    "DROPPED",
    "LOST FROM CLIENTS",
    "LOST TO THEM",
  ];
  let mut rows = vec![head.map(str::to_owned).to_vec()];
  let share = |sum: &Sum| {
    let thousandths = sum.lost * 1000 / (sum.lost + sum.packets).max(1);
    format!("{}.{}%", thousandths / 10, thousandths % 10)
  };
  for one in all {
    let dropped: u64 = one.dropped.iter().map(|(_, number)| number).sum();
    rows.push(vec![
      one.name.clone(),
      one.address.to_string(),
      one.calls.len().to_string(),
      one.announced.to_string(),
      dropped.to_string(),
      share(&one.from_client),
      share(&one.to_client),
    ]);
  }
  out.push('\n');
  table(out, &rows);
}

/// Why it is down, or else what went wrong last.
fn why(server: &ServerStatus) -> String {
  let trouble = server.last_trouble.as_ref();
  let trouble = trouble.map(|last| format!("{}, {}", last.what, ago(last.seconds_ago)));
  server.reason.clone().or(trouble).unwrap_or_default()
}

pub fn table(out: &mut String, rows: &[Vec<String>]) {
  let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
  let width = |column: usize| {
    rows
      .iter()
      .filter_map(|row| row.get(column))
      .map(|cell| cell.chars().count())
      .max()
      .unwrap_or(0)
  };
  let widths: Vec<usize> = (0..columns).map(width).collect();
  for row in rows {
    let mut line = String::new();
    for (cell, width) in row.iter().zip(&widths) {
      // Writing into a text can't fail.
      let _ = write!(line, "{cell:width$}  ");
    }
    out.push_str(line.trim_end());
    out.push('\n');
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn columns_line_up_without_spaces_at_the_end() {
    let row = |cells: [&str; 2]| cells.map(str::to_owned).to_vec();
    let mut out = String::new();
    table(
      &mut out,
      &[row(["A", "B"]), row(["long", ""]), row(["x", "y"])],
    );
    assert_eq!(out, "A     B\nlong\nx     y\n");
  }
}
