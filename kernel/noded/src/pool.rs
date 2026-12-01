//! Which template process serves which tenant.
//!
//! The clones of a template process share its memory: all of them map its
//! snapshot copy-on-write, code included, and whoever shares pages with
//! another tenant can time its accesses to them (Flush+Reload). So by
//! default no template process serves two tenants.
//!
//! * A configured template without a `tenant` is a recipe. noded keeps one
//!   process of it ready that belongs to nobody, the *spare*. The first
//!   sandbox a tenant creates from the recipe takes the spare: from then on
//!   that process is the tenant's, and the next spare starts. Taking a
//!   spare that is ready costs the sandbox nothing.
//! * A tenant's process never goes to another tenant and never becomes the
//!   spare again. It ends when it was without sandboxes for the idle
//!   timeout, or earlier, if it has none, to make room for another
//!   ([`Pool::evict`]). It cannot end while it has a sandbox: a template's
//!   clones die with it. If it dies, its sandboxes are gone, and the
//!   tenant's next one takes the spare.
//! * A template with a `tenant` is that tenant's alone, and one with
//!   `share_between_tenants` serves all of them. Each has one process, that
//!   is kept running.
//!
//! Who has which process, and how many sandboxes use it, is decided under
//! one lock, so a process is never stopped while a sandbox is being made
//! from it. Nothing here blocks under that lock or takes another one but
//! that of a template's process, so it may be taken under `Node`'s locks.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use hellovm_control::types::{TemplateStatus, TenantTemplate};

use crate::config::{Config, TemplateConfig};
use crate::template::{self, Template, SHUTDOWN};

/// How long [`Pool::acquire`] waits for a spare that is starting. With the
/// clone's own deadline, less than the API waits for the node.
const WAIT_FOR_SPARE: Duration = Duration::from_secs(5);

/// Why there is no template process for a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoTemplate {
    /// No such template (for this tenant).
    NotFound,
    /// It is starting, or does not start.
    NotReady,
    /// As many tenants as may have a template process here, all with
    /// sandboxes.
    Full,
}

/// A tenant's process.
struct Owned {
    template: Arc<Template>,
    /// Sandboxes that use it, those being made included.
    users: usize,
    /// When `users` last became 0.
    idle_since: Instant,
}

/// The processes of one configured template.
#[derive(Default)]
struct Slot {
    /// The process that belongs to nobody: the spare or, if the template
    /// is not a recipe, the only one.
    main: Option<Arc<Template>>,
    tenants: BTreeMap<String, Owned>,
    /// A process of it has become ready before, so waiting for the next
    /// one is worth it.
    works: bool,
    /// How many processes of it were started.
    starts: u64,
}

struct State {
    slots: Vec<Slot>,
    /// Numbers the recipes' processes: each needs a socket of its own.
    next: u64,
}

pub struct Pool {
    configs: Vec<TemplateConfig>,
    /// Where the template sockets are.
    dir: PathBuf,
    max_tenant_templates: usize,
    idle_timeout: Duration,
    state: Mutex<State>,
    /// A process became ready, was taken or ended.
    changed: Condvar,
}

/// A use of a template process by a sandbox: the process is not stopped
/// before it is dropped.
pub struct Lease {
    pool: Arc<Pool>,
    slot: usize,
    /// Whose process it is (`None`: it is never stopped for being idle).
    tenant: Option<String>,
    template: Arc<Template>,
}

impl Lease {
    pub fn template(&self) -> &Template {
        &self.template
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(tenant) = &self.tenant else { return };
        let mut state = self.pool.lock();
        // Unless the process ended (and the tenant may have another now).
        if let Some(owned) = state.slots[self.slot]
            .tenants
            .get_mut(tenant)
            .filter(|o| Arc::ptr_eq(&o.template, &self.template))
        {
            owned.users -= 1;
            if owned.users == 0 {
                owned.idle_since = Instant::now();
            }
        }
    }
}

impl Pool {
    pub fn new(config: &Config, dir: &Path) -> Pool {
        Pool {
            configs: config.templates.clone(),
            dir: dir.to_path_buf(),
            max_tenant_templates: config.max_tenant_templates,
            idle_timeout: Duration::from_secs(config.template_idle_timeout),
            state: Mutex::new(State {
                slots: config.templates.iter().map(|_| Slot::default()).collect(),
                next: 0,
            }),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The most template processes there can be at once.
    pub fn max_processes(config: &Config) -> usize {
        config.templates.len() + config.max_tenant_templates
    }

    /// Starts the threads that keep the templates running.
    pub fn start(self: &Arc<Self>, hellovm: &Path, egress: Option<&Path>) -> std::io::Result<()> {
        for (slot, config) in self.configs.iter().enumerate() {
            let pool = Arc::clone(self);
            let (hellovm, egress) = (hellovm.to_path_buf(), egress.map(Path::to_path_buf));
            std::thread::Builder::new()
                .name(format!("template-{}", config.name))
                .spawn(move || pool.supervise(slot, &hellovm, egress.as_deref()))?;
        }
        Ok(())
    }

    /// Keeps a process of template `slot` that belongs to nobody running
    /// until noded shuts down: starts one, waits until it is taken or has
    /// ended, and starts the next.
    fn supervise(self: &Arc<Self>, slot: usize, hellovm: &Path, egress: Option<&Path>) {
        let name = &self.configs[slot].name;
        let mut delay = Duration::from_millis(250);
        while !SHUTDOWN.load(Ordering::SeqCst) {
            let started = Instant::now();
            let template = self.add(slot);
            let run = {
                let (pool, template) = (Arc::clone(self), Arc::clone(&template));
                let (hellovm, egress) = (hellovm.to_path_buf(), egress.map(Path::to_path_buf));
                // A thread of its own for each process: the process dies
                // with the thread that started it.
                std::thread::Builder::new()
                    .name(format!("template-{name}-run"))
                    .spawn(move || {
                        let ready = || pool.ready(slot);
                        if let Err(err) =
                            template::run_once(&template, &hellovm, egress.as_deref(), &ready)
                        {
                            log::warn!("template {}: {err}", template.config.name);
                        }
                        pool.ended(slot, &template);
                    })
            };
            if let Err(err) = run {
                log::warn!("template {name}: no thread to run it: {err}");
                self.ended(slot, &template);
            }
            let taken = self.wait_until_gone(slot, &template);
            // One that was taken, or ran for a while, is followed by the
            // next at once; one that keeps failing, less and less often.
            if taken || started.elapsed() > Duration::from_secs(60) {
                delay = Duration::from_millis(250);
            } else if !SHUTDOWN.load(Ordering::SeqCst) {
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        }
    }

    /// A new process of template `slot` that belongs to nobody (to be
    /// started by the caller).
    fn add(&self, slot: usize) -> Arc<Template> {
        let config = &self.configs[slot];
        let mut state = self.lock();
        // Names have no dots, so no two templates can have the same socket.
        let socket = if config.per_tenant() {
            state.next += 1;
            format!("{}.{}.sock", config.name, state.next)
        } else {
            format!("{}.sock", config.name)
        };
        let template = Arc::new(Template::new(config.clone(), self.dir.join(socket)));
        let slot = &mut state.slots[slot];
        slot.starts += 1;
        slot.main = Some(Arc::clone(&template));
        template
    }

    /// Waits until `template` is not the process that belongs to nobody
    /// any more. Returns whether a tenant took it.
    fn wait_until_gone(&self, slot: usize, template: &Arc<Template>) -> bool {
        let state = self.lock();
        let is = |t: &Option<Arc<Template>>| t.as_ref().is_some_and(|t| Arc::ptr_eq(t, template));
        let _gone = self
            .changed
            .wait_while(state, |state| is(&state.slots[slot].main))
            .unwrap_or_else(|e| e.into_inner());
        template.was_taken()
    }

    fn ready(&self, slot: usize) {
        self.lock().slots[slot].works = true;
        self.changed.notify_all();
    }

    /// The process of `template` ended.
    fn ended(&self, slot: usize, template: &Arc<Template>) {
        let mut state = self.lock();
        let slot = &mut state.slots[slot];
        if slot.main.as_ref().is_some_and(|t| Arc::ptr_eq(t, template)) {
            slot.main = None;
        }
        slot.tenants
            .retain(|_, o| !Arc::ptr_eq(&o.template, template));
        drop(state);
        self.changed.notify_all();
    }

    /// The template `name` as `tenant` may use it.
    fn find(&self, name: &str, tenant: &str) -> Result<usize, NoTemplate> {
        self.configs
            .iter()
            .position(|c| c.name == name && c.tenant.as_ref().is_none_or(|only| only == tenant))
            .ok_or(NoTemplate::NotFound)
    }

    /// The configuration of template `name` if `tenant` may use it.
    pub fn config(&self, name: &str, tenant: &str) -> Option<&TemplateConfig> {
        Some(&self.configs[self.find(name, tenant).ok()?])
    }

    /// The process to make a sandbox of template `name` for `tenant` from:
    /// the tenant's, or else the spare, which is the tenant's from now on.
    /// Waits a little for a spare that is starting.
    pub fn acquire(self: &Arc<Self>, name: &str, tenant: &str) -> Result<Lease, NoTemplate> {
        let slot = self.find(name, tenant)?;
        let deadline = Instant::now() + WAIT_FOR_SPARE;
        let mut state = self.lock();
        loop {
            let got = self.try_acquire(&mut state, slot, tenant);
            let left = deadline.saturating_duration_since(Instant::now());
            match got {
                Err(NoTemplate::NotReady) if state.slots[slot].works && !left.is_zero() => {
                    state = self
                        .changed
                        .wait_timeout(state, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                Err(why) => return Err(why),
                Ok(template) => {
                    let per_tenant = self.configs[slot].per_tenant();
                    drop(state);
                    self.changed.notify_all();
                    return Ok(Lease {
                        pool: Arc::clone(self),
                        slot,
                        tenant: per_tenant.then(|| tenant.to_string()),
                        template,
                    });
                }
            }
        }
    }

    fn try_acquire(
        &self,
        state: &mut State,
        slot: usize,
        tenant: &str,
    ) -> Result<Arc<Template>, NoTemplate> {
        if self.configs[slot].per_tenant() {
            if let Some(owned) = state.slots[slot].tenants.get_mut(tenant) {
                owned.users += 1;
                return Ok(Arc::clone(&owned.template));
            }
        }
        let main = &state.slots[slot].main;
        let Some(template) = main.clone().filter(|t| t.is_ready()) else {
            return Err(NoTemplate::NotReady);
        };
        if self.configs[slot].per_tenant() {
            let owned: usize = state.slots.iter().map(|s| s.tenants.len()).sum();
            if owned >= self.max_tenant_templates && Self::evict_from(state).is_none() {
                return Err(NoTemplate::Full);
            }
            let slot = &mut state.slots[slot];
            slot.main = None;
            template.take(tenant);
            slot.tenants.insert(
                tenant.to_string(),
                Owned {
                    template: Arc::clone(&template),
                    users: 1,
                    idle_since: Instant::now(),
                },
            );
        }
        Ok(template)
    }

    /// Stops the tenants' process that has been without sandboxes longest
    /// (none: `None`), to make room. Returns the memory it held.
    pub fn evict(&self) -> Option<u64> {
        Self::evict_from(&mut self.lock())
    }

    fn evict_from(state: &mut State) -> Option<u64> {
        let (_, slot, tenant) = state
            .slots
            .iter()
            .enumerate()
            .flat_map(|(i, slot)| slot.tenants.iter().map(move |(t, o)| (i, t, o)))
            .filter(|(_, _, o)| o.users == 0)
            .map(|(i, t, o)| (o.idle_since, i, t.clone()))
            .min()?;
        let template = state.slots[slot].tenants.remove(&tenant)?.template;
        template.stop("to make room");
        Some(template.memory())
    }

    /// Stops the tenants' processes that were without sandboxes for the
    /// idle timeout.
    pub fn stop_idle(&self) {
        let mut state = self.lock();
        for slot in &mut state.slots {
            slot.tenants.retain(|_, owned| {
                let idle = owned.users == 0 && owned.idle_since.elapsed() >= self.idle_timeout;
                if idle {
                    owned.template.stop("it was idle");
                }
                !idle
            });
        }
    }

    /// Every process there is.
    fn all(&self) -> Vec<Arc<Template>> {
        let state = self.lock();
        let owned = |s: &'_ Slot| -> Vec<Arc<Template>> {
            s.tenants
                .values()
                .map(|o| Arc::clone(&o.template))
                .collect()
        };
        state
            .slots
            .iter()
            .flat_map(|s| s.main.iter().cloned().chain(owned(s)))
            .collect()
    }

    /// Measures the memory of every process.
    pub fn measure(&self) {
        for template in self.all() {
            template.measure();
        }
    }

    /// What all processes hold, as last measured.
    pub fn memory(&self) -> u64 {
        self.all()
            .iter()
            .fold(0u64, |sum, t| sum.saturating_add(t.memory()))
    }

    pub fn status(&self) -> Vec<TemplateStatus> {
        let state = self.lock();
        self.configs
            .iter()
            .zip(&state.slots)
            .map(|(config, slot)| TemplateStatus {
                name: config.name.clone(),
                ready: slot.main.as_ref().is_some_and(|t| t.is_ready()),
                starts: slot.starts,
                tenant: config.tenant.clone(),
                pid: slot.main.as_ref().and_then(|t| t.pid()),
                memory_limit_bytes: Some(config.memory_limit_mb << 20),
                tenants: slot
                    .tenants
                    .iter()
                    .map(|(tenant, owned)| TenantTemplate {
                        tenant: tenant.clone(),
                        pid: owned.template.pid(),
                        sandboxes: owned.users,
                    })
                    .collect(),
            })
            .collect()
    }

    /// Ends every process (at shutdown, with [`SHUTDOWN`] set); the clones
    /// die with them.
    pub fn stop_all(&self) {
        for template in self.all() {
            template.stop("noded shuts down");
        }
    }

    /// Removes the sockets that are left (after [`Pool::stop_all`]).
    pub fn remove_sockets(&self) {
        for template in self.all() {
            let _ = std::fs::remove_file(&template.socket);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pool whose processes are only said to run.
    fn pool(templates: &str, max: usize, idle_timeout: u64) -> Arc<Pool> {
        let config = Config::parse(&format!(
            r#"{{"node":"n1","listen":"127.0.0.1:0","token":"0123456789abcdef0123456789",
                "hellovm":"/bin/hellovm","state_dir":"/tmp/x",
                "max_tenant_templates":{max},"template_idle_timeout":{idle_timeout},
                "templates":[{templates}]}}"#
        ))
        .unwrap();
        Arc::new(Pool::new(&config, Path::new("/nonexistent")))
    }

    const RECIPE: &str = r#"{"name":"py","root":"/"}"#;

    /// Starts the next process that belongs to nobody, ready at once.
    fn start(pool: &Pool, slot: usize) -> Arc<Template> {
        let template = pool.add(slot);
        template.set_ready(true);
        pool.ready(slot);
        template
    }

    fn same(lease: &Lease, template: &Arc<Template>) -> bool {
        Arc::ptr_eq(&lease.template, template)
    }

    #[test]
    fn no_process_serves_two_tenants() {
        let pool = pool(RECIPE, 8, 600);
        let first = start(&pool, 0);
        let acme = pool.acquire("py", "acme").unwrap();
        assert!(same(&acme, &first) && first.was_taken());
        // It is acme's, so it is not there for beta, which needs its own.
        assert!(pool.lock().slots[0].main.is_none());
        let second = start(&pool, 0);
        let beta = pool.acquire("py", "beta").unwrap();
        assert!(same(&beta, &second) && !same(&beta, &first));
        assert_ne!(first.socket, second.socket);
        // Each tenant gets its own again, also with a new spare there, and
        // after its sandboxes are gone.
        let third = start(&pool, 0);
        drop((acme, beta));
        for (tenant, template) in [("acme", &first), ("beta", &second)] {
            assert!(same(&pool.acquire("py", tenant).unwrap(), template));
        }
        assert!(!third.was_taken());
        let status = &pool.status()[0];
        assert!(status.ready && status.tenant.is_none() && status.starts == 3);
        let tenants: Vec<_> = status.tenants.iter().map(|t| t.tenant.as_str()).collect();
        assert_eq!(tenants, ["acme", "beta"]);
    }

    /// A tenant's processes of two recipes are its own too.
    #[test]
    fn recipes_do_not_share_processes() {
        let pool = pool(r#"{"name":"a","root":"/"},{"name":"b","root":"/"}"#, 8, 600);
        let (a, b) = (start(&pool, 0), start(&pool, 1));
        assert!(same(&pool.acquire("a", "acme").unwrap(), &a));
        assert!(same(&pool.acquire("b", "acme").unwrap(), &b));
        assert_eq!(pool.acquire("c", "acme").err(), Some(NoTemplate::NotFound));
    }

    #[test]
    fn dedicated_and_shared_templates_have_one_process() {
        let pool = pool(
            r#"{"name":"own","root":"/","tenant":"acme"},
               {"name":"all","root":"/","share_between_tenants":true}"#,
            1,
            600,
        );
        let (own, all) = (start(&pool, 0), start(&pool, 1));
        assert_eq!(
            pool.acquire("own", "beta").err(),
            Some(NoTemplate::NotFound)
        );
        assert!(same(&pool.acquire("own", "acme").unwrap(), &own));
        let leases: Vec<_> = ["acme", "beta", "gamma"]
            .iter()
            .map(|t| pool.acquire("all", t).unwrap())
            .collect();
        assert!(leases.iter().all(|l| same(l, &all)));
        // They count against no limit and are never stopped as idle.
        drop(leases);
        assert_eq!(pool.evict(), None);
        pool.stop_idle();
        assert!(!own.is_stopping() && !all.is_stopping());
        assert!(pool
            .status()
            .iter()
            .all(|t| t.ready && t.tenants.is_empty()));
    }

    #[test]
    fn only_processes_without_sandboxes_make_room_the_longest_idle_first() {
        let pool = pool(RECIPE, 2, 600);
        let first = start(&pool, 0);
        let acme = pool.acquire("py", "acme").unwrap();
        let second = start(&pool, 0);
        let beta = pool.acquire("py", "beta").unwrap();
        let third = start(&pool, 0);
        // Both are in use. Nothing is stopped, and the spare stays.
        assert_eq!(pool.acquire("py", "gamma").err(), Some(NoTemplate::Full));
        assert!(!first.is_stopping() && !second.is_stopping() && !third.was_taken());
        // A tenant with a process needs no room.
        let again = pool.acquire("py", "beta").unwrap();
        drop(beta);
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(pool.evict(), None, "beta still has a sandbox");
        drop(again);
        std::thread::sleep(Duration::from_millis(2));
        drop(acme);
        // beta's has been idle longer.
        let gamma = pool.acquire("py", "gamma").unwrap();
        assert!(same(&gamma, &third));
        assert!(second.is_stopping() && !first.is_stopping());
        // beta's next sandbox does not get the process that is ending, and
        // acme's makes room for it.
        let fourth = start(&pool, 0);
        assert!(same(&pool.acquire("py", "beta").unwrap(), &fourth));
        assert!(first.is_stopping() && !third.is_stopping());
    }

    #[test]
    fn idle_processes_end_and_those_in_use_do_not() {
        let pool = pool(RECIPE, 8, 1);
        let first = start(&pool, 0);
        let lease = pool.acquire("py", "acme").unwrap();
        let spare = start(&pool, 0);
        std::thread::sleep(Duration::from_millis(1100));
        pool.stop_idle();
        assert!(!first.is_stopping(), "in use");
        drop(lease);
        pool.stop_idle();
        assert!(!first.is_stopping(), "idle only now");
        std::thread::sleep(Duration::from_millis(1100));
        pool.stop_idle();
        assert!(first.is_stopping() && !spare.is_stopping());
        // Whatever becomes of its process, the tenant gets a fresh one.
        assert!(same(&pool.acquire("py", "acme").unwrap(), &spare));
    }

    /// A lease of a process that died says nothing about the tenant's next.
    #[test]
    fn a_process_that_died_is_replaced() {
        let pool = pool(RECIPE, 8, 600);
        let first = start(&pool, 0);
        let old = pool.acquire("py", "acme").unwrap();
        let second = start(&pool, 0);
        pool.ended(0, &first);
        let new = pool.acquire("py", "acme").unwrap();
        assert!(same(&new, &second));
        drop(old);
        assert_eq!(pool.status()[0].tenants[0].sandboxes, 1);
        assert_eq!(pool.evict(), None, "in use");
        drop(new);
        assert!(pool.evict().is_some());
        // One that dies as the spare is not taken.
        let third = start(&pool, 0);
        pool.ended(0, &third);
        assert!(pool.lock().slots[0].main.is_none() && !third.was_taken());
    }

    /// The first process of a recipe is not waited for (it may never
    /// start), later ones are, and tenants that wait at the same time get
    /// different ones.
    #[test]
    fn tenants_wait_for_the_next_spare() {
        let pool = pool(RECIPE, 8, 600);
        let begin = Instant::now();
        assert_eq!(pool.acquire("py", "acme").err(), Some(NoTemplate::NotReady));
        assert!(begin.elapsed() < Duration::from_secs(2));
        start(&pool, 0);
        let acme = pool.acquire("py", "acme").unwrap();
        let waiting: Vec<_> = ["beta", "gamma", "beta"]
            .into_iter()
            .map(|tenant| {
                let pool = Arc::clone(&pool);
                std::thread::spawn(move || (tenant, pool.acquire("py", tenant).unwrap()))
            })
            .collect();
        for _ in 0..2 {
            let spare = start(&pool, 0);
            assert!(pool.wait_until_gone(0, &spare));
        }
        let leases: Vec<_> = waiting.into_iter().map(|t| t.join().unwrap()).collect();
        for (tenant, lease) in &leases {
            assert!(!same(lease, &acme.template));
            for (other, theirs) in &leases {
                assert_eq!(tenant == other, same(lease, &theirs.template));
            }
        }
        assert_eq!(pool.status()[0].tenants.len(), 3);
    }
}
