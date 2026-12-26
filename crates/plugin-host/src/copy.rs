use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use limentin_config::{Plugin as Config, PluginFile};
use tokio::task::yield_now;
use tokio::time::timeout;
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Engine, Store, UpdateDeadline};
use wasmtime_wasi::WasiCtx;

use crate::host::{Bindings, Errors, Memory, PluginPre, State, Steps, explain};
use crate::load::Shared;

/// How exactly we measure how long a plugin computes. After each tick, it lets others go first.
const TICK: Duration = Duration::from_millis(5);

/// One for all plugins. Compiled code only runs with the engine that compiled it.
static ENGINE: OnceLock<Result<Engine, String>> = OnceLock::new();

fn engine() -> Result<&'static Engine, String> {
  let make = || {
    let mut config = wasmtime::Config::new();
    config.epoch_interruption(true);
    let engine = Engine::new(&config).map_err(|error| error.to_string())?;
    let clock = engine.clone();
    // It has a thread of its own, because plugins may keep all those of the runtime busy.
    std::thread::Builder::new()
      .name("plugin-clock".to_owned())
      .spawn(move || {
        loop {
          std::thread::sleep(TICK);
          clock.increment_epoch();
        }
      })
      .map_err(|error| error.to_string())?;
    Ok(engine)
  };
  ENGINE.get_or_init(make).as_ref().map_err(Clone::clone)
}

/// One plugin as code of this computer.
pub struct Makes {
  pub component: Component,
  ready: PluginPre<State>,
  shared: Arc<Shared>,
  settings: String,
  memory: usize,
  most_ticks: u32,
  wait: Duration,
}

/// A plugin with its own memory.
pub struct Copy {
  pub store: Store<State>,
  pub bindings: Bindings,
  pub steps: Steps,
  pub requests: u32,
}

impl Makes {
  /// `component` is the same code, if it was compiled before.
  pub fn new(
    component: Option<Component>,
    content: &[u8],
    config: &Config,
    file: &PluginFile,
    shared: Arc<Shared>,
  ) -> Result<Self, String> {
    let engine = engine()?;
    let component = match component {
      Some(component) => component,
      None => Component::new(engine, content)
        .map_err(|error| format!("{}: it is no component: {error}", file.file.display()))?,
    };
    let mut linker = Linker::<State>::new(engine);
    let ready = wasmtime_wasi::p2::add_to_linker_async(&mut linker)
      .and_then(|()| Bindings::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state))
      .and_then(|()| PluginPre::new(linker.instantiate_pre(&component)?));
    let ready = ready.map_err(|error| {
      let file = file.file.display();
      format!("{file}: it doesn't fit this gateway: {error:#}")
    })?;
    let ticks = file.cpu.as_millis().div_ceil(TICK.as_millis());
    Ok(Self {
      component,
      ready,
      shared,
      settings: config.settings.clone(),
      memory: file.memory,
      // The first tick can come at once.
      most_ticks: u32::try_from(ticks).unwrap_or(u32::MAX).saturating_add(1),
      wait: config.wait,
    })
  }

  /// A new copy, which has read its settings. In a box, because it is rare and large.
  pub fn copy(&self) -> Pin<Box<dyn Future<Output = Result<Copy, String>> + Send + '_>> {
    Box::pin(self.make_copy())
  }

  async fn make_copy(&self) -> Result<Copy, String> {
    let mut wasi = WasiCtx::builder();
    // No files, no network, no environment.
    wasi
      .allow_tcp(false)
      .allow_udp(false)
      .stderr(Errors(Arc::clone(&self.shared)));
    let state = State {
      shared: Arc::clone(&self.shared),
      wasi: wasi.build(),
      resources: ResourceTable::new(),
      memory: Memory {
        most: self.memory,
        used: 0,
      },
      message: None,
      facts: Vec::new(),
      caller: None,
      ticks: 0,
    };
    let mut store = Store::new(self.component.engine(), state);
    store.limiter(|state| &mut state.memory);
    store.set_epoch_deadline(1);
    let most = self.most_ticks;
    store.epoch_deadline_callback(move |mut store| {
      let state = store.data_mut();
      state.ticks += 1;
      if state.ticks > most {
        return Err(wasmtime::Error::msg("it computed for too long"));
      }
      // Only this one lets the runtime look at its connections and timers before it comes back.
      Ok(UpdateDeadline::YieldCustom(1, Box::pin(yield_now())))
    });
    let start = async {
      let bindings = self.ready.instantiate_async(&mut store).await?;
      let steps = bindings.call_start(&mut store, &self.settings).await?;
      wasmtime::Result::Ok((bindings, steps))
    };
    let (bindings, steps) = match timeout(self.wait, start).await {
      Err(_) => return Err("it can't start: it waited for too long".to_owned()),
      Ok(Err(error)) => return Err(format!("it can't start: {}", explain(&error))),
      Ok(Ok(started)) => started,
    };
    Ok(Copy {
      steps: steps.map_err(|why| format!("it doesn't start: {why}"))?,
      store,
      bindings,
      requests: 0,
    })
  }
}
