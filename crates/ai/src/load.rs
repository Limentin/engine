/// How busy a model server says it is.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Load {
  pub waiting: f64,
  pub running: f64,
  /// The part of its memory for conversations that is in use, from 0 to 1.
  pub memory: f64,
}

/// `vLLM`, `SGLang` and the server of `llama.cpp`.
const WAITING: [&str; 3] = [
  "vllm:num_requests_waiting",
  "sglang:num_queue_reqs",
  "llamacpp:requests_deferred",
];
const RUNNING: [&str; 3] = [
  "vllm:num_requests_running",
  "sglang:num_running_reqs",
  "llamacpp:requests_processing",
];
const MEMORY: [&str; 4] = [
  "vllm:kv_cache_usage_perc",
  // Until version 0.10.
  "vllm:gpu_cache_usage_perc",
  "sglang:token_usage",
  "llamacpp:kv_cache_usage_ratio",
];

impl Load {
  /// Reads a page in the format of Prometheus. `None` if nothing in it is about this.
  #[must_use]
  pub fn read(page: &str) -> Option<Self> {
    let mut load = Self::default();
    let mut has_any = false;
    for line in page.lines() {
      let Some((name, value)) = read_line(line) else {
        continue;
      };
      // One page can be about several engines.
      if WAITING.contains(&name) {
        load.waiting += value;
      } else if RUNNING.contains(&name) {
        load.running += value;
      } else if MEMORY.contains(&name) {
        load.memory = load.memory.max(value);
      } else {
        continue;
      }
      has_any = true;
    }
    has_any.then_some(load)
  }
}

fn read_line(line: &str) -> Option<(&str, f64)> {
  let end = line.find(['{', ' '])?;
  let (name, rest) = line.split_at_checked(end)?;
  let rest = match rest.rsplit_once('}') {
    Some((_, rest)) => rest,
    None => rest,
  };
  // A time may follow.
  let value = rest.split_ascii_whitespace().next()?.parse::<f64>().ok()?;
  (value.is_finite() && value >= 0.0).then_some((name, value))
}

/// What is known about a server when a request comes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Busy {
  pub load: Load,
  /// Requests that went there since it last said how it is.
  pub sent_since: u32,
  /// The part of this request that it probably still has in its cache, from 0 to 1.
  pub cached: f64,
}

/// A server with less of it is a better choice. A full memory is worse than a queue, because
/// then conversations get thrown out and read again. What is cached is worth about one place in
/// the queue for each quarter of the request.
#[must_use]
pub fn score(busy: &Busy) -> f64 {
  let queue = busy.load.waiting + f64::from(busy.sent_since) + busy.load.running * 0.25;
  let full = if busy.load.memory > 0.9 { 8.0 } else { 0.0 };
  queue + busy.load.memory * 2.0 + full - busy.cached * 4.0
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reads_what_model_servers_say() {
    let page = "# HELP vllm:num_requests_waiting Number of requests waiting.\n\
      vllm:num_requests_waiting{engine=\"0\",model_name=\"a } b\"} 3.0\n\
      vllm:num_requests_waiting{engine=\"1\"} 1\n\
      vllm:num_requests_waiting_by_reason{reason=\"x\"} 50\n\
      vllm:num_requests_running{engine=\"0\"} 8.0 1700000000\n\
      vllm:kv_cache_usage_perc{engine=\"0\"} 0.25\n\
      vllm:kv_cache_usage_perc{engine=\"1\"} 0.5\n";
    let expected = Load {
      waiting: 4.0,
      running: 8.0,
      memory: 0.5,
    };
    assert_eq!(Load::read(page), Some(expected));
    let other = "llamacpp:requests_deferred 2\nllamacpp:requests_processing 1\n";
    assert_eq!(Load::read(other).map(|load| load.waiting), Some(2.0));
    for nothing in ["", "up 1\n", "vllm:num_requests_waiting NaN", "{ } {"] {
      assert_eq!(Load::read(nothing), None, "{nothing}");
    }
  }

  #[test]
  fn a_queue_a_full_memory_and_a_cached_prompt_count() {
    let busy = |waiting, memory, cached| Busy {
      load: Load {
        waiting,
        running: 4.0,
        memory,
      },
      sent_since: 0,
      cached,
    };
    // Each time, the first is the better choice.
    for (better, worse) in [
      (busy(0.0, 0.5, 0.0), busy(3.0, 0.5, 0.0)),
      (busy(0.0, 0.3, 0.0), busy(0.0, 0.8, 0.0)),
      (busy(2.0, 0.5, 0.9), busy(0.0, 0.5, 0.0)),
      (busy(0.0, 0.5, 0.0), busy(9.0, 0.5, 1.0)),
      (busy(3.0, 0.5, 0.0), busy(0.0, 0.97, 0.0)),
    ] {
      assert!(score(&better) < score(&worse), "{better:?} {worse:?}");
    }
    let sent = Busy {
      sent_since: 2,
      ..busy(0.0, 0.5, 0.0)
    };
    assert!(score(&busy(1.0, 0.5, 0.0)) < score(&sent));
  }
}
