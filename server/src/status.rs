//! ADR-0028: what the administrator of a closed server sees about its host.
//!
//! The server reads the host's processor, memory, disk and network counters
//! itself, as the unprivileged service user, keeps a week of samples in its
//! database and answers only its administrator, through the signed session
//! path like the other administrator routes. Nothing here leaves the server
//! by any other way, and nothing describes one member: the counts are totals.
use crate::Failure;
use axum::http::StatusCode;
use serde_json::{json, Value};
use sqlx::PgConnection;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// The number of this server build. It grows with every change that an
/// installed server should receive; the application compares it with the
/// number of the server it carries.
pub const RELEASE: u32 = release(include_str!("../RELEASE"));

const fn release(text: &str) -> u32 {
    let bytes = text.as_bytes();
    let (mut value, mut i) = (0u32, 0);
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        value = value * 10 + (bytes[i] - b'0') as u32;
        i += 1;
    }
    assert!(
        value > 0,
        "server/RELEASE must start with a positive number"
    );
    value
}

/// How often the host is read.
pub(crate) const TICK: Duration = Duration::from_secs(60);
/// Readings between two stored samples: one sample every five minutes.
const TICKS_PER_SAMPLE: u32 = 5;
/// The step of the stored samples, in seconds.
const STEP: i64 = 300;
const DAY: i64 = 24 * 3600;
/// Charts reach back a week; traffic is summed over 30 days, so samples are
/// kept that long.
const WEEK: i64 = 7 * DAY;
const KEEP_SAMPLES: i64 = 30 * DAY;
/// The voice relay's control port (`deploy/one-touch/install.sh`).
const RELAY_PORT: u16 = 34781;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.id_status_samples(at BIGINT PRIMARY KEY CHECK(at>0),cpu REAL NOT NULL,memory REAL,disk REAL,rx BIGINT NOT NULL CHECK(rx>=0),tx BIGINT NOT NULL CHECK(tx>=0))";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// One look at the host's counters. Counters are totals since boot.
#[derive(Clone, Debug, Default, PartialEq)]
struct Reading {
    /// Processor time spent working, and all processor time, in ticks.
    busy: u64,
    total: u64,
    cores: u32,
    /// When the host booted, seconds since the epoch; 0 if unknown.
    boot: i64,
    memory_total: u64,
    memory_available: u64,
    disk_total: u64,
    disk_free: u64,
    /// Bytes received and sent on the interface of the default route.
    rx: u64,
    tx: u64,
    /// Receive and transmit errors of that interface.
    errors: u64,
}

/// `/proc/stat`: working and total processor ticks, cores, boot time.
fn parse_stat(text: &str) -> (u64, u64, u32, i64) {
    let (mut busy, mut total, mut cores, mut boot) = (0, 0, 0, 0);
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        match fields.next() {
            Some("cpu") => {
                // user nice system idle iowait irq softirq steal; the guest
                // columns after them are already counted in user and nice.
                let ticks: Vec<u64> = fields.take(8).filter_map(|f| f.parse().ok()).collect();
                total = ticks.iter().sum();
                let idle = ticks.get(3).copied().unwrap_or(0) + ticks.get(4).copied().unwrap_or(0);
                busy = total.saturating_sub(idle);
            }
            Some(name)
                if name.len() > 3
                    && name.starts_with("cpu")
                    && name[3..].bytes().all(|b| b.is_ascii_digit()) =>
            {
                cores += 1;
            }
            Some("btime") => boot = fields.next().and_then(|f| f.parse().ok()).unwrap_or(0),
            _ => {}
        }
    }
    (busy, total, cores, boot)
}

/// `/proc/meminfo`: total and available memory in bytes.
pub(crate) fn parse_meminfo(text: &str) -> (u64, u64) {
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.split_ascii_whitespace().next())
            .and_then(|kb| kb.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    (field("MemTotal:"), field("MemAvailable:"))
}

/// `/proc/net/route`: the interface of the IPv4 default route.
fn default_interface(route: &str) -> Option<&str> {
    route.lines().skip(1).find_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        let interface = fields.next()?;
        (fields.next()? == "00000000").then_some(interface)
    })
}

/// `/proc/net/dev`: received bytes, sent bytes and errors of `interface`,
/// or of every interface but the loopback when none is named.
fn parse_net(dev: &str, interface: Option<&str>) -> (u64, u64, u64) {
    let (mut rx, mut tx, mut errors) = (0u64, 0u64, 0u64);
    for line in dev.lines() {
        let Some((name, counters)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if match interface {
            Some(wanted) => name != wanted,
            None => name == "lo",
        } {
            continue;
        }
        let fields: Vec<u64> = counters
            .split_ascii_whitespace()
            .filter_map(|f| f.parse().ok())
            .collect();
        // receive: bytes packets errs ...(8 columns); transmit: bytes packets errs ...
        if fields.len() >= 11 {
            rx += fields[0];
            tx += fields[8];
            errors += fields[2] + fields[10];
        }
    }
    (rx, tx, errors)
}

/// `PRETTY_NAME` of `/etc/os-release`, bounded: it is shown as it is.
pub(crate) fn parse_os(text: &str) -> String {
    text.lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .map(|name| name.trim().trim_matches('"'))
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect()
}

/// Size and free space, in bytes, of the filesystem that holds `path`.
pub(crate) fn filesystem(path: &Path) -> (u64, u64) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return (0, 0);
    };
    // SAFETY: `path` is a valid C string and `stat` a zeroed out-parameter
    // that statvfs fills on success.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return (0, 0);
    }
    let block = stat.f_frsize as u64;
    (
        (stat.f_blocks as u64).saturating_mul(block),
        (stat.f_bavail as u64).saturating_mul(block),
    )
}

/// Where the host is read from: `/` and the directory of the database.
pub(crate) struct Host {
    root: PathBuf,
    data: PathBuf,
    /// Whether `data` is the directory the database named as its own, and
    /// not a place measured for want of it.
    named: bool,
}

impl Host {
    /// The real host. `data` is a path on the filesystem that holds the
    /// database; without one the root filesystem is measured. `named` says
    /// that the database itself named that path.
    pub(crate) fn system(data: Option<&Path>, named: bool) -> Self {
        Self {
            root: PathBuf::from("/"),
            data: data.map_or_else(|| PathBuf::from("/"), Path::to_path_buf),
            named: named && data.is_some(),
        }
    }

    /// A host whose files lie under `root`, for tests.
    pub(crate) fn at(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            data: root.to_path_buf(),
            named: true,
        }
    }

    fn text(&self, path: &str) -> String {
        std::fs::read_to_string(self.root.join(path)).unwrap_or_default()
    }

    fn read(&self) -> Reading {
        let (busy, total, cores, boot) = parse_stat(&self.text("proc/stat"));
        let (memory_total, memory_available) = parse_meminfo(&self.text("proc/meminfo"));
        let route = self.text("proc/net/route");
        let (rx, tx, errors) = parse_net(&self.text("proc/net/dev"), default_interface(&route));
        let (disk_total, disk_free) = filesystem(&self.data);
        Reading {
            busy,
            total,
            cores,
            boot,
            memory_total,
            memory_available,
            disk_total,
            disk_free,
            rx,
            tx,
            errors,
        }
    }

    fn os(&self) -> String {
        parse_os(&self.text("etc/os-release"))
    }

    /// The distribution asks for a reboot after an update of the kernel or
    /// of a system library.
    fn restart_required(&self) -> bool {
        self.root.join("run/reboot-required").exists()
    }
}

/// The used share of something whose size is `total` and of which `free` is
/// left. `None` when the size could not be read: a missing measurement is
/// neither empty nor full.
fn used(free: u64, total: u64) -> Option<f64> {
    (total > 0).then(|| 1.0 - share(free, total))
}

/// The share of `part` in `whole`, between 0 and 1.
fn share(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64).clamp(0.0, 1.0)
    }
}

/// How far a counter moved. A counter that went back was reset by a reboot.
fn moved(before: u64, after: u64) -> u64 {
    if after >= before {
        after - before
    } else {
        after
    }
}

/// The working share of the processor between two readings.
fn load(before: &Reading, after: &Reading) -> f64 {
    if after.total <= before.total || after.busy < before.busy {
        return 0.0;
    }
    share(after.busy - before.busy, after.total - before.total)
}

/// A stored sample: five minutes of the host.
#[derive(Debug, PartialEq)]
struct Sample {
    at: i64,
    cpu: f64,
    /// Used shares; `None` when the host did not say how much there is.
    memory: Option<f64>,
    disk: Option<f64>,
    rx: u64,
    tx: u64,
}

#[derive(Default)]
struct Live {
    /// The newest reading and when it was taken.
    latest: Option<(Reading, i64)>,
    /// The reading the last stored sample ended with.
    sampled: Option<Reading>,
    ticks: u32,
    /// Over the last minute: working share, bytes per second in and out.
    cpu: f64,
    rx_rate: f64,
    tx_rate: f64,
    /// Whether the voice relay accepts connections; `None` before the first check.
    calls: Option<bool>,
    /// The newest report the administrator has seen in the list (before the
    /// first look: the server's start), and how many arrived after it, as
    /// of the last reading.
    reports_read: Option<crate::reports::Mark>,
    reports_unread: i64,
}

/// The disk asks for attention from this used share, and urgently from the
/// second one: the shares the applications judge by.
pub(crate) const DISK_LOW: f64 = 0.80;
const DISK_CRITICAL: f64 = 0.90;
/// The voice relay is down for the administrator once it did not answer
/// this many readings in a row: one missed connection is not an alert.
const CALLS_DOWN_TICKS: u32 = 3;

/// What the server wakes its administrator for (ADR-0028): a nearly full
/// disk, a full one, a voice relay that does not answer, a system that asks
/// for a restart, a report from a member that the administrator has not
/// seen in the list yet. The names are the server's own bookkeeping; a wake
/// carries none of them.
fn alerts(
    disk: Option<f64>,
    calls_down: bool,
    restart: bool,
    report: bool,
) -> BTreeSet<&'static str> {
    let mut found = BTreeSet::new();
    match disk {
        Some(used) if used >= DISK_CRITICAL => {
            found.insert("disk_critical");
        }
        Some(used) if used >= DISK_LOW => {
            found.insert("disk_low");
        }
        _ => {}
    }
    if calls_down {
        found.insert("calls_down");
    }
    if restart {
        found.insert("restart_required");
    }
    if report {
        found.insert("new_report");
    }
    found
}

/// A wake that the administrator's phone did not follow by asking for the
/// status is sent again after this many seconds, this many times at most: a
/// wake is one attempt, and the relay or the phone may have been out of
/// reach at that moment.
const WAKE_AGAIN: i64 = 15 * 60;
const WAKES_AGAIN: u32 = 8;

/// What the administrator was woken for and has not read yet.
struct Watch {
    /// What was wrong at the last reading: what the status tells as alerts.
    told: BTreeSet<&'static str>,
    /// Readings in a row in which the voice relay did not answer.
    calls_missed: u32,
    /// When the administrator was last woken for a full disk: the daily
    /// reminder counts from there, whatever else was told meanwhile.
    disk_told: i64,
    /// What the administrator's phone was woken for and has not read in a
    /// status since, each with the serial at which it joined. Something that
    /// is no longer wrong leaves it at the next reading: nobody is woken
    /// again for what went away.
    pending: BTreeMap<&'static str, u64>,
    /// Grows whenever something joins `pending`: a status read acknowledges
    /// each thing that was pending when it began, not what came (or came
    /// again) while it ran.
    serial: u64,
    /// When the phone was last woken for `pending`, and how often again
    /// since something last joined it.
    woken: i64,
    again: u32,
    /// Seconds after which an unread wake is sent again.
    again_after: i64,
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            told: BTreeSet::new(),
            calls_missed: 0,
            disk_told: 0,
            pending: BTreeMap::new(),
            serial: 0,
            woken: 0,
            again: 0,
            again_after: WAKE_AGAIN,
        }
    }
}

impl Watch {
    /// Whether to wake the administrator for what is wrong `now`: for
    /// something that was not wrong at the last reading, once a day for a
    /// full disk that stays full, and again every quarter of an hour, eight
    /// times at most, while the phone has not read it in a status. What
    /// went away is forgotten, so that it is told again when it comes back,
    /// and is not waited for any more.
    fn judge(&mut self, now: BTreeSet<&'static str>, at: i64) -> bool {
        let critical = now.contains("disk_critical");
        let remind = critical && at - self.disk_told >= DAY;
        if critical && (remind || !self.told.contains("disk_critical")) {
            self.disk_told = at;
        }
        let mut joined: Vec<&'static str> = now.difference(&self.told).copied().collect();
        if remind {
            joined.push("disk_critical");
        }
        self.pending.retain(|name, _| now.contains(name));
        self.told = now;
        if !joined.is_empty() {
            self.serial += 1;
            for name in joined {
                self.pending.insert(name, self.serial);
            }
            self.woken = at;
            self.again = 0;
            return true;
        }
        if !self.pending.is_empty()
            && at - self.woken >= self.again_after
            && self.again < WAKES_AGAIN
        {
            self.woken = at;
            self.again += 1;
            return true;
        }
        false
    }

    /// A status that began when the serial was `covered` reached the
    /// administrator's phone: each thing that was pending then is read.
    /// Something that joined while the status was being put together, also
    /// the same thing coming again, stays pending.
    fn read(&mut self, covered: u64) {
        self.pending.retain(|_, joined| *joined > covered);
    }
}

/// The host as the server last saw it.
pub(crate) struct Monitor {
    host: Host,
    started: i64,
    relay: Option<SocketAddr>,
    live: Mutex<Live>,
    watch: Mutex<Watch>,
    /// Signalled when something new needs the administrator: the server
    /// then wakes the administrator's phone, which asks for the status.
    pub(crate) alert: tokio::sync::Notify,
}

impl Monitor {
    pub(crate) fn new(host: Host, relay: Option<std::net::Ipv4Addr>) -> Arc<Self> {
        let monitor = Arc::new(Self {
            host,
            started: now(),
            relay: relay.map(|ip| SocketAddr::from((ip, RELAY_PORT))),
            live: Mutex::new(Live::default()),
            watch: Mutex::new(Watch::default()),
            alert: tokio::sync::Notify::new(),
        });
        // A first reading, so that the first answer already has the totals.
        monitor.tick(now());
        monitor
    }

    fn live(&self) -> std::sync::MutexGuard<'_, Live> {
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The used share of the filesystem that holds the database, read now;
    /// `None` when it cannot be read, or when the database did not name its
    /// directory and another place is measured in its stead.
    pub(crate) fn disk_used(&self) -> Option<f64> {
        if !self.host.named {
            return None;
        }
        let (total, free) = filesystem(&self.host.data);
        used(free, total)
    }

    /// Whether something the administrator was woken for is still unread.
    pub(crate) fn unread(&self) -> bool {
        !self.watching().pending.is_empty()
    }

    /// Read the host. Every fifth reading closes a sample to store.
    fn tick(&self, at: i64) -> Option<Sample> {
        let reading = self.host.read();
        let mut live = self.live();
        if let Some((before, then)) = live.latest.clone() {
            let seconds = (at - then).max(1) as f64;
            live.cpu = load(&before, &reading);
            live.rx_rate = moved(before.rx, reading.rx) as f64 / seconds;
            live.tx_rate = moved(before.tx, reading.tx) as f64 / seconds;
        }
        live.latest = Some((reading.clone(), at));
        live.ticks += 1;
        let Some(before) = live.sampled.clone() else {
            live.sampled = Some(reading);
            live.ticks = 0;
            return None;
        };
        if live.ticks < TICKS_PER_SAMPLE {
            return None;
        }
        live.ticks = 0;
        live.sampled = Some(reading.clone());
        Some(Sample {
            at,
            cpu: load(&before, &reading),
            memory: used(reading.memory_available, reading.memory_total),
            disk: used(reading.disk_free, reading.disk_total),
            rx: moved(before.rx, reading.rx),
            tx: moved(before.tx, reading.tx),
        })
    }

    fn watching(&self) -> std::sync::MutexGuard<'_, Watch> {
        self.watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What needs the administrator as of the last reading, confirmed: the
    /// voice relay only after it missed three readings in a row. With it,
    /// the serial a status read hands back to `seen` once it succeeded.
    fn confirmed(&self) -> (Vec<&'static str>, u64) {
        let watch = self.watching();
        (watch.told.iter().copied().collect(), watch.serial)
    }

    /// A status that began at serial `covered` was put together without a
    /// failure and goes to the administrator's phone.
    fn seen(&self, covered: u64) {
        self.watching().read(covered);
    }

    /// The administrator opened the list of reports when the report numbered
    /// `seen` was the last to have arrived: only a report after that one is
    /// new. The alert for reports ends here and now, not at the next
    /// reading: a report that arrives before that reading must be news again.
    ///
    /// The watch is held throughout, as `watch` holds it while it judges: a
    /// reading either sees the list as opened, or is over before it was.
    pub(crate) fn reports_read(&self, seen: crate::reports::Mark) {
        let mut watch = self.watching();
        {
            let mut live = self.live();
            if live.reports_read.is_none_or(|before| seen > before) {
                live.reports_read = Some(seen);
            }
            live.reports_unread = 0;
        }
        watch.told.remove("new_report");
        watch.pending.remove("new_report");
    }

    /// The count of unread reports that a reading found for the mark
    /// `counted_for`. It is kept only if that mark still stands: a count
    /// made before the administrator opened the list is of reports that
    /// have been seen since.
    fn reports_counted(&self, counted_for: crate::reports::Mark, unread: i64) {
        let mut live = self.live();
        if live.reports_read == Some(counted_for) {
            live.reports_unread = unread;
        }
    }

    /// What was there when the server started is not news: `last` is the
    /// number of the last report then. The server calls this once its
    /// reports table is ready and before it takes requests, so every report
    /// it accepts afterwards is after this mark.
    pub(crate) fn reports_baseline(&self, last: crate::reports::Mark) {
        let mut live = self.live();
        if live.reports_read.is_none() {
            live.reports_read = Some(last);
        }
    }

    /// The last report the administrator has seen; `None` until the server
    /// has looked at what was there when it started.
    pub(crate) fn reports_seen(&self) -> Option<crate::reports::Mark> {
        self.live().reports_read
    }

    /// After a reading: whether something new needs the administrator.
    fn watch(&self, at: i64) -> bool {
        // Held from before the state is read to the end of the judgement:
        // see `reports_read`.
        let mut watch = self.watching();
        let (disk, calls, report) = {
            let live = self.live();
            (
                live.latest
                    .as_ref()
                    .and_then(|(reading, _)| used(reading.disk_free, reading.disk_total)),
                live.calls,
                live.reports_unread > 0,
            )
        };
        watch.calls_missed = match calls {
            Some(false) => watch.calls_missed.saturating_add(1),
            _ => 0,
        };
        let now = alerts(
            disk,
            watch.calls_missed >= CALLS_DOWN_TICKS,
            self.host.restart_required(),
            report,
        );
        watch.judge(now, at)
    }

    /// Read the host every minute and store a sample every five, for as
    /// long as the server runs.
    pub(crate) fn run(self: &Arc<Self>, pool: sqlx::PgPool, tick: Duration) {
        // An unread wake is sent again after fifteen readings: a quarter of
        // an hour at the reading of a minute.
        self.watching().again_after = ((tick.as_secs_f64() * 15.0).round() as i64).max(1);
        let monitor = self.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(tick);
            every.tick().await;
            loop {
                every.tick().await;
                if let Some(relay) = monitor.relay {
                    let reachable = tokio::time::timeout(
                        Duration::from_secs(3),
                        tokio::net::TcpStream::connect(relay),
                    )
                    .await
                    .is_ok_and(|connected| connected.is_ok());
                    monitor.live().calls = Some(reachable);
                }
                let sample = monitor.tick(now());
                // (If the database did not answer at the start, the mark is
                // taken at the first reading that it does.)
                match monitor.reports_seen() {
                    Some(seen) => {
                        let unread = crate::reports::unread(&pool, seen).await;
                        monitor.reports_counted(seen, unread);
                    }
                    None => {
                        // (Only a monitor started without `reports_baseline`.)
                        if let Ok(last) = crate::reports::newest(&pool).await {
                            monitor.reports_baseline(last);
                        }
                    }
                }
                if monitor.watch(now()) {
                    monitor.alert.notify_one();
                }
                if let Some(sample) = sample {
                    // A sample that cannot be stored is a gap in a chart.
                    let _ = store(&pool, &sample).await;
                }
            }
        });
    }
}

async fn store(pool: &sqlx::PgPool, sample: &Sample) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let (rx, tx_bytes) = (
        i64::try_from(sample.rx).unwrap_or(i64::MAX),
        i64::try_from(sample.tx).unwrap_or(i64::MAX),
    );
    sqlx::query("INSERT INTO id_status_samples(at,cpu,memory,disk,rx,tx) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(at) DO NOTHING")
        .bind(sample.at)
        .bind(sample.cpu as f32)
        .bind(sample.memory.map(|share| share as f32))
        .bind(sample.disk.map(|share| share as f32))
        .bind(rx)
        .bind(tx_bytes)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM id_status_samples WHERE at < $1")
        .bind(sample.at - KEEP_SAMPLES)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// A step of a chart: its start, the average shares (memory and disk only where
/// they were measured) and the bytes in and out.
type Point = (i64, f64, Option<f64>, Option<f64>, i64, i64);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    range: String,
}

/// Whether a part of the server works: `ok`, `down`, or `off` when this
/// server does not have it.
pub(crate) fn part(configured: bool, working: bool) -> &'static str {
    match (configured, working) {
        (false, _) => "off",
        (true, true) => "ok",
        (true, false) => "down",
    }
}

/// The administrator's routes about the host. The caller has checked that
/// the request comes from the administrator's current phone; this runs
/// inside its transaction and only reads.
pub(crate) async fn handle(
    conn: &mut PgConnection,
    monitor: &Monitor,
    helper: Option<&crate::helper::Helper>,
    wake: &'static str,
    (online, online_limit, capacity): (usize, usize, Option<crate::capacity::Capacity>),
    route: &str,
    body: &[u8],
) -> Result<Value, Failure> {
    match route {
        "/v3/admin/server/status" => {
            serde_json::from_slice::<Empty>(body).map_err(|_| crate::invalid())?;
            // What the monitor holds as alerts now. They are acknowledged at
            // the end, once every query below has succeeded: a status that
            // fails must not cancel the wake that asked for it.
            let (mut alerts, covered) = monitor.confirmed();
            let at = now();
            // The totals are read now; the rates are the last minute's.
            let reading = monitor.host.read();
            let (cpu, rx_rate, tx_rate, calls) = {
                let live = monitor.live();
                (live.cpu, live.rx_rate, live.tx_rate, live.calls)
            };
            let data: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
                .fetch_one(&mut *conn)
                .await?;
            let (day_rx, day_tx): (i64, i64) = sqlx::query_as("SELECT COALESCE(LEAST(sum(rx),9223372036854775807),0)::bigint,COALESCE(LEAST(sum(tx),9223372036854775807),0)::bigint FROM id_status_samples WHERE at > $1")
                .bind(at - DAY)
                .fetch_one(&mut *conn)
                .await?;
            // The last 30 days to the sample: a sample holds the five minutes
            // that end at its time.
            let (month_rx, month_tx): (i64, i64) = sqlx::query_as("SELECT COALESCE(LEAST(sum(rx),9223372036854775807),0)::bigint,COALESCE(LEAST(sum(tx),9223372036854775807),0)::bigint FROM id_status_samples WHERE at > $1")
                .bind(at - 30 * DAY)
                .fetch_one(&mut *conn)
                .await?;
            let members: i64 =
                sqlx::query_scalar("SELECT count(*) FROM id_memberships WHERE state='active'")
                    .fetch_one(&mut *conn)
                    .await?;
            let invitations: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM id_invitations WHERE state='open' AND taken < places AND expires > $1",
            )
            .bind(at)
            .fetch_one(&mut *conn)
            .await?;
            let reports: i64 = sqlx::query_scalar(crate::reports::OPEN)
                .fetch_one(&mut *conn)
                .await?;
            // Those the administrator has not seen in the list yet.
            let reports_seen = monitor.reports_seen();
            let reports_unread: i64 = match reports_seen {
                Some(seen) => {
                    sqlx::query_scalar(crate::reports::UNREAD)
                        .bind(seen)
                        .fetch_one(&mut *conn)
                        .await?
                }
                None => 0,
            };
            // The helper's record is read once for both fields of the answer.
            let last = helper.map_or((Value::Null, Value::Null), |h| {
                crate::helper::last_both(&h.state)
            });
            // The push relay out of use is nothing the server can wake for,
            // but a phone that looks by itself is told.
            if wake == "down" {
                alerts.push("wake_down");
            }
            monitor.seen(covered);
            Ok(json!({
                "release": RELEASE,
                "now": at,
                "started": monitor.started,
                "boot": reading.boot,
                "system": monitor.host.os(),
                "restart_required": monitor.host.restart_required(),
                "cores": reading.cores,
                "cpu": cpu,
                "memory": {"total": reading.memory_total, "available": reading.memory_available},
                "disk": {"total": reading.disk_total, "free": reading.disk_free, "data": data},
                "network": {
                    "in": rx_rate, "out": tx_rate, "errors": reading.errors,
                    "day": {"received": day_rx, "sent": day_tx},
                    "month": {"received": month_rx, "sent": month_tx},
                },
                "calls": part(monitor.relay.is_some(), calls.unwrap_or(true)),
                "wake": wake,
                // What an alert is due for, as the monitor confirmed it at its
                // last reading. `calls` above is the last probe alone; here
                // the voice relay counts only after three missed in a row.
                "alerts": alerts,
                // Whether the host has the root helper that restarts, reboots
                // and cleans (its socket is there), and what its last action came to.
                "helper": helper.is_some_and(|h| h.socket.exists()),
                "action": last.0,
                // An update is no command: told in a field of its own, which
                // an application built before updates existed does not read.
                "update": last.1,
                "members": members,
                // People connected now and how many the server lets connect:
                // totals, like the members.
                "online": online,
                "online_limit": online_limit,
                // What the host was measured to serve when it started.
                "capacity": capacity.map(|c| json!({
                    "people": c.people,
                    "bound": c.bound.name(),
                    "cores": c.hardware.cores,
                    "speed": (c.hardware.speed * 100.0).round() / 100.0,
                    "memory": c.hardware.memory,
                    "descriptors": c.hardware.descriptors,
                })),
                "invitations": invitations,
                "reports": reports,
                "reports_unread": reports_unread,
                // The number of the last report the administrator has seen:
                // it moves when the list is opened, so a phone can tell a
                // report that came after a look at the list from the ones
                // it has told of already.
                "reports_seen": reports_seen,
            }))
        }
        "/v3/admin/server/history" => {
            let request: History = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
            let at = now();
            // A day in the stored five-minute samples, a week by the hour.
            let (step, since) = match request.range.as_str() {
                "day" => (STEP, at - DAY),
                "week" => (3600, at - WEEK),
                _ => return Err(crate::invalid()),
            };
            let rows: Vec<Point> = sqlx::query_as("SELECT (at/$1)*$1 AS slot,avg(cpu)::float8,avg(memory)::float8,avg(disk)::float8,sum(rx)::bigint,sum(tx)::bigint FROM id_status_samples WHERE at > $2 GROUP BY slot ORDER BY slot")
                .bind(step)
                .bind(since)
                .fetch_all(&mut *conn)
                .await?;
            let points: Vec<Value> = rows
                .into_iter()
                .map(|(slot, cpu, memory, disk, rx, tx)| json!([slot, cpu, memory, disk, rx, tx]))
                .collect();
            Ok(json!({"step": step, "points": points}))
        }
        _ => Err(Failure(StatusCode::UNAUTHORIZED, "unauthorized")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 50 0 25 400 25 0 0 0 0 0\ncpu1 50 0 25 400 25 0 0 0 0 0\nintr 1\nbtime 1700000000\ncpufreq 3\n";
    const MEMINFO: &str =
        "MemTotal:        2000000 kB\nMemFree:          100000 kB\nMemAvailable:     500000 kB\n";
    const ROUTE: &str = "Iface\tDestination\tGateway \tFlags\neth0\t0000FEA9\t00000000\t0005\neth0\t00000000\t0101A8C0\t0003\n";
    const DEV: &str = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:    900       9    0    0    0     0          0         0      900       9    0    0    0     0       0          0\n  eth0:   5000      50    1    0    0     0          0         0     7000      70    2    0    0     0       0          0\n docker0:  10       1    0    0    0     0          0         0       20       2    0    0    0     0       0          0\n";

    #[test]
    fn release_is_the_number_in_the_file() {
        assert_eq!(release("7\n"), 7);
        assert_eq!(release("12"), 12);
        assert_eq!(RELEASE, release(include_str!("../RELEASE")));
    }

    #[test]
    fn processor_counters() {
        assert_eq!(parse_stat(STAT), (150, 1000, 2, 1_700_000_000));
        assert_eq!(parse_stat(""), (0, 0, 0, 0));
    }

    #[test]
    fn memory_in_bytes() {
        assert_eq!(parse_meminfo(MEMINFO), (2_048_000_000, 512_000_000));
        assert_eq!(parse_meminfo("nothing"), (0, 0));
    }

    #[test]
    fn network_of_the_default_route() {
        assert_eq!(default_interface(ROUTE), Some("eth0"));
        assert_eq!(default_interface("Iface\tDestination\n"), None);
        assert_eq!(parse_net(DEV, Some("eth0")), (5000, 7000, 3));
        // Without a default route: everything but the loopback.
        assert_eq!(parse_net(DEV, None), (5010, 7020, 3));
        assert_eq!(parse_net(DEV, Some("wlan0")), (0, 0, 0));
    }

    #[test]
    fn system_name_is_bounded_plain_text() {
        assert_eq!(
            parse_os("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"),
            "Ubuntu 24.04.1 LTS"
        );
        assert_eq!(parse_os("ID=debian\n"), "");
        assert_eq!(
            parse_os(&format!("PRETTY_NAME=\"{}\"", "x".repeat(200))).len(),
            64
        );
    }

    #[test]
    fn counters_that_went_back_were_reset() {
        assert_eq!(moved(10, 25), 15);
        assert_eq!(moved(25, 10), 10);
        let before = Reading {
            busy: 100,
            total: 1000,
            ..Default::default()
        };
        let after = Reading {
            busy: 150,
            total: 1200,
            ..Default::default()
        };
        assert!((load(&before, &after) - 0.25).abs() < 1e-9);
        assert_eq!(load(&after, &before), 0.0);
        assert_eq!(share(1, 0), 0.0);
    }

    fn host(root: &Path) -> Host {
        Host {
            root: root.to_path_buf(),
            data: root.to_path_buf(),
            named: true,
        }
    }

    fn write(root: &Path, path: &str, text: &str) {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }

    fn root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("paranoid-status-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn a_host_is_read_from_its_files() {
        let root = root("read");
        write(&root, "proc/stat", STAT);
        write(&root, "proc/meminfo", MEMINFO);
        write(&root, "proc/net/route", ROUTE);
        write(&root, "proc/net/dev", DEV);
        write(
            &root,
            "etc/os-release",
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n",
        );
        let host = host(&root);
        let reading = host.read();
        assert_eq!(
            (
                reading.busy,
                reading.total,
                reading.cores,
                reading.rx,
                reading.tx
            ),
            (150, 1000, 2, 5000, 7000)
        );
        assert!(reading.disk_total > 0 && reading.disk_free <= reading.disk_total);
        assert_eq!(host.os(), "Debian GNU/Linux 13 (trixie)");
        assert!(!host.restart_required());
        write(&root, "run/reboot-required", "");
        assert!(host.restart_required());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn an_unreadable_host_is_zeros_not_a_failure() {
        let root = root("empty");
        let reading = host(&root.join("missing")).read();
        assert_eq!(reading, Reading::default());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn every_fifth_reading_closes_a_sample() {
        let root = root("ticks");
        write(&root, "proc/stat", STAT);
        write(&root, "proc/meminfo", MEMINFO);
        write(&root, "proc/net/route", ROUTE);
        write(&root, "proc/net/dev", DEV);
        let monitor = Monitor::new(host(&root), None);
        // The host works half of the time and moves 600 bytes a minute each way.
        let mut sample = None;
        for minute in 1..=5u64 {
            write(
                &root,
                "proc/stat",
                &format!(
                    "cpu  {} 0 50 {} 50 0 0 0\ncpu0 0 0 0 0\n",
                    100 + 60 * minute,
                    800 + 60 * minute
                ),
            );
            write(
                &root,
                "proc/net/dev",
                &format!(
                    "  eth0: {} 0 0 0 0 0 0 0 {} 0 0 0 0 0 0 0\n",
                    5000 + 600 * minute,
                    7000 + 600 * minute
                ),
            );
            assert!(sample.is_none());
            sample = monitor.tick(1000 + 60 * minute as i64);
        }
        let sample = sample.expect("the fifth reading closes a sample");
        assert_eq!((sample.at, sample.rx, sample.tx), (1300, 3000, 3000));
        assert!((sample.cpu - 0.5).abs() < 1e-9, "{}", sample.cpu);
        assert!((sample.memory.unwrap() - 0.75).abs() < 1e-9);
        assert!(sample.disk.is_some());
        let live = monitor.live();
        assert!((live.cpu - 0.5).abs() < 1e-9);
        assert!((live.rx_rate - 10.0).abs() < 1e-9);
        drop(live);
        // The next sample starts from here.
        assert!(monitor.tick(1360).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_reading_that_is_missing_is_not_stored_as_full() {
        assert_eq!(used(0, 0), None);
        assert_eq!(used(25, 100), Some(0.75));
        // A host whose memory and disk cannot be read, through a whole sample.
        let root = root("missing");
        write(&root, "proc/stat", STAT);
        let monitor = Monitor::new(
            Host {
                root: root.clone(),
                data: root.join("no-such-directory"),
                named: true,
            },
            None,
        );
        let mut sample = None;
        for minute in 1..=5 {
            assert!(sample.is_none());
            sample = monitor.tick(1000 + 60 * minute);
        }
        let sample = sample.expect("the fifth reading closes a sample");
        assert_eq!((sample.memory, sample.disk), (None, None));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parts_of_the_server() {
        assert_eq!(part(false, true), "off");
        assert_eq!(part(true, true), "ok");
        assert_eq!(part(true, false), "down");
    }

    #[test]
    fn the_administrator_is_woken_for_what_is_new() {
        // What counts: a nearly full disk, a full one, calls, a restart.
        assert!(alerts(Some(0.79), false, false, false).is_empty());
        assert_eq!(
            alerts(Some(0.80), false, false, false),
            BTreeSet::from(["disk_low"])
        );
        assert_eq!(
            alerts(Some(0.95), true, true, false),
            BTreeSet::from(["calls_down", "disk_critical", "restart_required"])
        );
        assert!(alerts(None, false, false, false).is_empty());

        let mut watch = Watch::default();
        let at = 1_800_000_000;
        // Nothing wrong: nobody is woken.
        assert!(!watch.judge(alerts(Some(0.5), false, false, false), at));
        // Something new: once, not at every reading while it lasts.
        assert!(watch.judge(alerts(Some(0.85), false, false, false), at + 60));
        assert!(!watch.judge(alerts(Some(0.86), false, false, false), at + 120));
        // Another thing beside it is new; so is a disk that got worse.
        assert!(watch.judge(alerts(Some(0.86), false, true, false), at + 180));
        assert!(watch.judge(alerts(Some(0.91), false, true, false), at + 240));
        assert!(!watch.judge(alerts(Some(0.92), false, true, false), at + 300));
        // The phone asked for the status: nothing is pending.
        watch.pending.clear();
        // A full disk that stays full is told again a day after it was last
        // told, whatever else was told meanwhile.
        assert!(watch.judge(alerts(Some(0.92), true, true, false), at + DAY / 2));
        watch.pending.clear();
        assert!(!watch.judge(alerts(Some(0.92), true, true, false), at + 240 + DAY - 1));
        assert!(watch.judge(alerts(Some(0.92), true, true, false), at + 240 + DAY));
        watch.pending.clear();
        // What went away and comes back is new again; what only went away is not.
        assert!(!watch.judge(alerts(Some(0.5), false, false, false), at + 2 * DAY));
        assert!(watch.judge(alerts(Some(0.5), false, true, false), at + 2 * DAY + 60));
        // A nearly full disk alone is not repeated daily.
        watch.pending.clear();
        assert!(watch.judge(alerts(Some(0.85), false, false, false), at + 3 * DAY));
        watch.pending.clear();
        assert!(!watch.judge(alerts(Some(0.85), false, false, false), at + 5 * DAY));
    }

    #[test]
    fn a_wake_nobody_followed_is_sent_again() {
        let mut watch = Watch::default();
        let at = 1_800_000_000;
        let wrong = || alerts(Some(0.5), false, true, false);
        assert!(watch.judge(wrong(), at));
        // The phone did not ask: again after a quarter of an hour, not before,
        // eight times at most.
        assert!(!watch.judge(wrong(), at + WAKE_AGAIN - 1));
        let mut again = 0;
        for minute in 1..=24 * 60 {
            if watch.judge(wrong(), at + minute * 60) {
                again += 1;
            }
        }
        assert_eq!(again, WAKES_AGAIN);
        // The phone asked for the status: nothing more is sent for it.
        let mut watch = Watch::default();
        assert!(watch.judge(wrong(), at));
        watch.pending.clear();
        assert!(!watch.judge(wrong(), at + WAKE_AGAIN));
        // What went away needs no wake any more.
        let mut watch = Watch::default();
        assert!(watch.judge(wrong(), at));
        assert!(!watch.judge(alerts(Some(0.5), false, false, false), at + 60));
        assert!(!watch.judge(alerts(Some(0.5), false, false, false), at + WAKE_AGAIN));
    }

    #[test]
    fn a_new_report_is_told_until_the_list_is_opened() {
        let root = root("reports");
        write(&root, "proc/stat", STAT);
        let monitor = Monitor::new(host(&root), None);
        let at = 1_800_000_000;
        let _ = monitor.watch(at);
        monitor.seen(monitor.confirmed().1);
        assert_eq!(monitor.reports_seen(), None);
        // A report arrived: a wake, once; a second one beside it is no news.
        monitor.live().reports_unread = 1;
        assert!(monitor.watch(at + 60));
        assert!(monitor.confirmed().0.contains(&"new_report"));
        monitor.live().reports_unread = 2;
        assert!(!monitor.watch(at + 120));
        // The administrator opens the list: nothing is unread, and the next
        // report is new again.
        monitor.reports_read(5);
        assert_eq!(monitor.reports_seen(), Some(5));
        // The alert ended with the look at the list, not at a later reading.
        assert!(!monitor.confirmed().0.contains(&"new_report"));
        // An older mark seen later does not move it back.
        monitor.reports_read(1);
        assert_eq!(monitor.reports_seen(), Some(5));
        assert!(!monitor.watch(at + 180));
        monitor.live().reports_unread = 1;
        assert!(monitor.watch(at + 240));
        // A count made for the mark before the list was opened arrives after
        // it: it is of reports seen since, and is dropped.
        monitor.seen(monitor.confirmed().1);
        monitor.reports_read(7);
        monitor.reports_counted(6, 3);
        assert!(!monitor.watch(at + 270));
        assert!(!monitor.confirmed().0.contains(&"new_report"));
        monitor.reports_counted(7, 0);
        // The list is opened, and another report arrives before the next
        // reading: it is news, although no reading saw the count at zero.
        monitor.seen(monitor.confirmed().1);
        monitor.reports_read(8);
        monitor.reports_counted(8, 1);
        assert!(monitor.watch(at + 300));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_status_acknowledges_what_it_covered_and_nothing_else() {
        let at = 1_800_000_000;
        let restart = || alerts(Some(0.5), false, true, false);
        // A status read that failed acknowledged nothing: the wake is due again.
        let mut watch = Watch::default();
        assert!(watch.judge(restart(), at));
        let covered = watch.serial;
        assert!(watch.judge(restart(), at + WAKE_AGAIN));
        // A read that succeeded stops it.
        watch.read(covered);
        assert!(!watch.judge(restart(), at + 2 * WAKE_AGAIN));
        // An alert that joined while a status was being put together is not
        // covered by that status: it stays pending.
        let mut watch = Watch::default();
        assert!(watch.judge(restart(), at));
        let covered = watch.serial;
        assert!(watch.judge(alerts(Some(0.85), false, true, false), at + 60));
        watch.read(covered);
        // The restart that status carried is read; the disk that came during
        // it is all that is left, and is woken for again while it lasts.
        assert_eq!(
            watch.pending.keys().copied().collect::<Vec<_>>(),
            ["disk_low"]
        );
        assert!(watch.judge(alerts(Some(0.85), false, true, false), at + 60 + WAKE_AGAIN));
        watch.read(watch.serial);
        assert!(!watch.judge(
            alerts(Some(0.85), false, true, false),
            at + 60 + 2 * WAKE_AGAIN
        ));
        // The same overlap, and the disk clears before the retry: the restart
        // was read, nothing is pending, nobody is woken.
        let mut watch = Watch::default();
        assert!(watch.judge(restart(), at));
        let covered = watch.serial;
        assert!(watch.judge(alerts(Some(0.85), false, true, false), at + 60));
        watch.read(covered);
        assert!(!watch.judge(restart(), at + 120));
        assert!(watch.pending.is_empty());
        assert!(!watch.judge(restart(), at + 60 + WAKE_AGAIN));
        // A thing that went away and came again while a status was put
        // together is a newer occurrence: that status does not cover it.
        let mut watch = Watch::default();
        assert!(watch.judge(restart(), at));
        let covered = watch.serial;
        assert!(!watch.judge(alerts(Some(0.5), false, false, false), at + 60));
        assert!(watch.judge(restart(), at + 120));
        watch.read(covered);
        assert_eq!(
            watch.pending.keys().copied().collect::<Vec<_>>(),
            ["restart_required"]
        );
        assert!(watch.judge(restart(), at + 120 + WAKE_AGAIN));
    }

    #[test]
    fn what_cleared_is_not_waited_for_beside_what_was_read() {
        let at = 1_800_000_000;
        let mut watch = Watch::default();
        // The disk is nearly full, and the phone has read that.
        assert!(watch.judge(alerts(Some(0.85), false, false, false), at));
        watch.read(watch.serial);
        // A restart is asked for and no longer asked for before the phone
        // looked: the disk it knows about is all that is left.
        assert!(watch.judge(alerts(Some(0.85), false, true, false), at + 60));
        assert!(!watch.judge(alerts(Some(0.85), false, false, false), at + 120));
        assert!(watch.pending.is_empty());
        assert!(!watch.judge(
            alerts(Some(0.85), false, false, false),
            at + 60 + WAKE_AGAIN
        ));
        assert!(!watch.judge(
            alerts(Some(0.85), false, false, false),
            at + 60 + 2 * WAKE_AGAIN
        ));
    }

    #[test]
    fn the_watch_reads_the_host_and_waits_for_calls_to_stay_down() {
        let root = root("watch");
        write(&root, "proc/stat", STAT);
        write(&root, "proc/meminfo", MEMINFO);
        let monitor = Monitor::new(host(&root), None);
        let at = 1_800_000_000;
        // Whatever the disk of the machine that runs this test is like, it
        // is told at most once.
        let _ = monitor.watch(at);
        assert!(!monitor.watch(at + 30));
        // The system asks for a restart: new, told once.
        write(&root, "run/reboot-required", "");
        assert!(monitor.watch(at + 60));
        assert!(!monitor.watch(at + 120));
        // One reading without the voice relay is no alert; three in a row are.
        monitor.live().calls = Some(false);
        assert!(!monitor.watch(at + 180));
        assert!(!monitor.watch(at + 240));
        assert!(monitor.watch(at + 300));
        assert!(!monitor.watch(at + 360));
        // The status tells an alert for the voice relay only once it is
        // confirmed; the dashboard's `calls` is the last probe alone.
        assert!(monitor.confirmed().0.contains(&"calls_down"));
        // The relay answers again, then stops again: counted from the start.
        monitor.live().calls = Some(true);
        assert!(!monitor.watch(at + 420));
        assert!(!monitor.confirmed().0.contains(&"calls_down"));
        monitor.live().calls = Some(false);
        assert!(!monitor.watch(at + 480));
        // One probe failed, the next one answers: never an alert.
        assert!(!monitor.confirmed().0.contains(&"calls_down"));
        monitor.live().calls = Some(true);
        assert!(!monitor.watch(at + 540));
        assert!(!monitor.confirmed().0.contains(&"calls_down"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
