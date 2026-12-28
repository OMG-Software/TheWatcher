//! Turns an agent's stored snapshots into the series the host page draws: one
//! per monitored thing (CPU, a disk, an interface, a watched process, ...),
//! each reduced to at most a few hundred buckets with the average, lowest and
//! highest reading in them, and a summary of the whole window.

use std::collections::{BTreeMap, HashMap};

use thewatcher::collector_config::CollectorConfig;
use thewatcher::metrics::SystemMetrics;

use crate::status_engine::{is_disk_monitored, is_network_monitored, network_mbps};

/// Snapshots read for one window: a week of 30-second readings in full. A
/// longer history is sampled evenly, so a year costs no more to read.
pub const MAX_SAMPLES: i64 = 21_000;
/// Slots read per store call: the store serves one call at a time, and the
/// agents' own readings must not wait behind a whole month of history.
pub const SLOTS_PER_READ: i64 = 500;
/// Disks, interfaces and processes drawn, each. The rest are left out.
const MAX_ITEMS: usize = 64;

/// How a window is read and reduced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub since_ms: i64,
    pub until_ms: i64,
    /// The most points a series may have.
    pub points: i64,
    /// One snapshot is read per this many milliseconds.
    pub sample_ms: i64,
    /// The width of one point. Never less than the collection interval, which
    /// would leave holes between readings.
    pub bucket_ms: i64,
}

impl Plan {
    pub fn new(since_ms: i64, until_ms: i64, points: i32, interval_seconds: i32) -> Self {
        let window = (until_ms - since_ms).max(1);
        let points = i64::from(points.max(1));
        // Samples and points are cut at multiples of their width since 1970,
        // so a graph does not shift as its window moves on. A window that
        // starts inside one then touches one more: that one is allowed for.
        let interval_ms = i64::from(interval_seconds.max(1)) * 1000;
        Self {
            since_ms,
            until_ms,
            points,
            sample_ms: div_ceil(window, MAX_SAMPLES - 1),
            bucket_ms: div_ceil(window, (points - 1).max(1)).max(interval_ms),
        }
    }

    /// The parts of the window to read one after the other, `[since, until]`
    /// each. They meet at slot borders, so no slot is read twice.
    pub fn reads(&self) -> impl Iterator<Item = (i64, i64)> + use<> {
        let Self {
            since_ms,
            until_ms,
            sample_ms,
            ..
        } = *self;
        let width = sample_ms * SLOTS_PER_READ;
        let first = since_ms / width;
        let last = until_ms / width;
        (first..=last).map(move |n| ((n * width).max(since_ms), ((n + 1) * width - 1).min(until_ms)))
    }
}

/// Division rounded up, for positive numbers (`i64::div_ceil` is unstable).
fn div_ceil(value: i64, by: i64) -> i64 {
    (value + by - 1) / by
}

/// What a series measures, and so its unit. The order is the order drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Measure {
    Cpu,
    Load1,
    Load5,
    Load15,
    Memory,
    Swap,
    Disk,
    DiskRead,
    DiskWrite,
    NetworkTotal,
    NetworkIn,
    NetworkOut,
    NetworkErrors,
    NetworkDrops,
    Process,
    Logins,
}

impl Measure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Load1 => "load_1m",
            Self::Load5 => "load_5m",
            Self::Load15 => "load_15m",
            Self::Memory => "memory",
            Self::Swap => "swap",
            Self::Disk => "disk",
            Self::DiskRead => "disk_read",
            Self::DiskWrite => "disk_write",
            Self::NetworkTotal => "network",
            Self::NetworkIn => "network_in",
            Self::NetworkOut => "network_out",
            Self::NetworkErrors => "network_errors",
            Self::NetworkDrops => "network_drops",
            Self::Process => "process",
            Self::Logins => "logins",
        }
    }

    pub fn unit(self) -> &'static str {
        match self {
            Self::Cpu | Self::Memory | Self::Swap | Self::Disk => "percent",
            Self::DiskRead | Self::DiskWrite => "bytes_per_second",
            Self::NetworkTotal | Self::NetworkIn | Self::NetworkOut => "mbps",
            Self::Load1 | Self::Load5 | Self::Load15 => "load",
            Self::NetworkErrors | Self::NetworkDrops | Self::Process | Self::Logins => "count",
        }
    }

    /// Series left out when every reading in the window is 0: a host without
    /// swap, or an OS that reports no load average or disk rates.
    fn hidden_when_zero(self) -> bool {
        matches!(
            self,
            Self::Load1
                | Self::Load5
                | Self::Load15
                | Self::Swap
                | Self::DiskRead
                | Self::DiskWrite
                | Self::NetworkErrors
                | Self::NetworkDrops
        )
    }
}

/// The readings of one bucket. A bucket without a reading has none.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    pub avg: f64,
    pub min: f64,
    pub max: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Summary {
    pub avg: f64,
    pub min: f64,
    pub max: f64,
    /// 95 of 100 readings were at or below this.
    pub p95: f64,
    pub last: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Series {
    pub measure: Measure,
    /// The mount point, interface or process; empty for the host's own.
    pub item: String,
    /// One per entry of [`History::times`].
    pub points: Vec<Option<Point>>,
    pub summary: Summary,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct History {
    /// The mean time of the snapshots in each bucket that has any, ascending.
    pub times: Vec<i64>,
    /// The snapshots used.
    pub samples: usize,
    pub first_ms: Option<i64>,
    pub last_ms: Option<i64>,
    pub series: Vec<Series>,
}

/// Every reading of one series: the snapshot's number and its value.
type Readings = Vec<(usize, f64)>;

/// Collects snapshots, oldest first, and reduces them to a [`History`].
pub struct HistoryBuilder<'a> {
    config: &'a CollectorConfig,
    plan: Plan,
    /// Since when each watched process was looked for.
    watched_since: HashMap<String, i64>,
    /// The time of each snapshot.
    times: Vec<i64>,
    readings: BTreeMap<(Measure, String), Readings>,
}

impl<'a> HistoryBuilder<'a> {
    pub fn new(config: &'a CollectorConfig, plan: Plan, watched_since: HashMap<String, i64>) -> Self {
        Self {
            config,
            plan,
            watched_since,
            times: Vec::new(),
            readings: BTreeMap::new(),
        }
    }

    fn put(&mut self, measure: Measure, item: &str, value: f64) {
        // Agents and old rows can hold NaN; a graph cannot.
        if value.is_finite() {
            self.readings
                .entry((measure, item.to_string()))
                .or_default()
                .push((self.times.len(), value));
        }
    }

    /// Only what the configuration monitors is kept, as it is now: a disk
    /// added to it yesterday shows its whole history. A process does not: an
    /// agent always reports the watched ones, but others only when they are
    /// among the busiest, so before the watch a missing one may have run.
    pub fn add(&mut self, timestamp_ms: i64, metrics: &SystemMetrics) {
        let config = self.config;
        self.put(Measure::Cpu, "", metrics.cpu.usage_percent);
        self.put(Measure::Load1, "", metrics.cpu.load_avg_1m);
        self.put(Measure::Load5, "", metrics.cpu.load_avg_5m);
        self.put(Measure::Load15, "", metrics.cpu.load_avg_15m);

        let memory = &metrics.memory;
        self.put(Measure::Memory, "", memory.usage_percent);
        if memory.swap_total_bytes > 0 {
            let used = memory.swap_used_bytes as f64 / memory.swap_total_bytes as f64;
            self.put(Measure::Swap, "", used * 100.0);
        }

        for disk in metrics.disks.iter().filter(|disk| is_disk_monitored(config, disk)) {
            let mount = &disk.mount_point;
            self.put(Measure::Disk, mount, disk.usage_percent);
            self.put(Measure::DiskRead, mount, disk.read_bytes_per_sec as f64);
            self.put(Measure::DiskWrite, mount, disk.write_bytes_per_sec as f64);
        }

        for network in metrics.networks.iter().filter(|net| is_network_monitored(config, net)) {
            let name = &network.interface_name;
            let mbps = |bytes: u64| bytes as f64 * 8.0 / 1_000_000.0;
            self.put(Measure::NetworkTotal, name, network_mbps(network));
            self.put(Measure::NetworkIn, name, mbps(network.bytes_recv_per_sec));
            self.put(Measure::NetworkOut, name, mbps(network.bytes_sent_per_sec));
            let errors = network.errors_in as f64 + network.errors_out as f64;
            let drops = network.drops_in as f64 + network.drops_out as f64;
            self.put(Measure::NetworkErrors, name, errors);
            self.put(Measure::NetworkDrops, name, drops);
        }

        for watch in config
            .processes
            .iter()
            .filter(|watch| watch.enabled && !watch.name.is_empty())
            .filter(|watch| {
                self.watched_since
                    .get(&watch.name)
                    .is_some_and(|since| *since <= timestamp_ms)
            })
            .collect::<Vec<_>>()
        {
            let running = metrics.top_processes.iter().filter(|p| p.name == watch.name).count();
            self.put(Measure::Process, &watch.name, running as f64);
        }

        // Without a reading there is no line, rather than one at 0.
        if config.logins.enabled && metrics.logins.available {
            self.put(Measure::Logins, "", metrics.logins.users().len() as f64);
        }
        self.times.push(timestamp_ms);
    }

    pub fn finish(self) -> History {
        // The bucket of each snapshot, numbered from 0 without the empty ones.
        let mut bucket_of = Vec::with_capacity(self.times.len());
        let mut buckets: Vec<(i64, Vec<i64>)> = Vec::new();
        let width = self.plan.bucket_ms;
        let first = self.plan.since_ms.div_euclid(width);
        for time in &self.times {
            // Only a single point is too few for the one that is cut; it takes all.
            let id = (time.div_euclid(width) - first).min(self.plan.points - 1);
            match buckets.last_mut() {
                Some((last, times)) if *last == id => times.push(*time),
                _ => buckets.push((id, vec![*time])),
            }
            bucket_of.push(buckets.len() - 1);
        }

        let mut items_drawn: BTreeMap<Measure, usize> = BTreeMap::new();
        let mut series = Vec::new();
        for ((measure, item), readings) in self.readings {
            if measure.hidden_when_zero() && readings.iter().all(|(_, value)| *value == 0.0) {
                continue;
            }
            let drawn = items_drawn.entry(measure).or_default();
            if *drawn == MAX_ITEMS {
                continue;
            }
            *drawn += 1;
            series.push(reduce(measure, item, &readings, &bucket_of, buckets.len()));
        }

        History {
            times: buckets
                .iter()
                .map(|(_, times)| {
                    let first = times[0];
                    first + times.iter().map(|time| time - first).sum::<i64>() / times.len() as i64
                })
                .collect(),
            samples: self.times.len(),
            first_ms: self.times.first().copied(),
            last_ms: self.times.last().copied(),
            series,
        }
    }
}

/// `readings` is never empty: a series exists from its first reading on.
fn reduce(measure: Measure, item: String, readings: &Readings, bucket_of: &[usize], buckets: usize) -> Series {
    let mut points: Vec<Option<Point>> = vec![None; buckets];
    let mut counts = vec![0_u32; buckets];
    for (snapshot, value) in readings {
        let bucket = bucket_of[*snapshot];
        counts[bucket] += 1;
        let point = points[bucket].get_or_insert(Point {
            avg: 0.0,
            min: *value,
            max: *value,
        });
        // The running mean: a sum of huge readings could overflow.
        point.avg += (value - point.avg) / f64::from(counts[bucket]);
        point.min = point.min.min(*value);
        point.max = point.max.max(*value);
    }

    let mut sorted: Vec<f64> = readings.iter().map(|(_, value)| *value).collect();
    sorted.sort_unstable_by(f64::total_cmp);
    let mut avg = 0.0;
    for (n, value) in sorted.iter().enumerate() {
        avg += (value - avg) / (n + 1) as f64;
    }
    // Nearest rank: the smallest reading that 95% are not above.
    let rank = (sorted.len() * 95).div_ceil(100).max(1);
    Series {
        measure,
        item,
        points,
        summary: Summary {
            avg,
            min: sorted[0],
            max: sorted[sorted.len() - 1],
            p95: sorted[rank - 1],
            last: readings[readings.len() - 1].1,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use thewatcher::collector_config::{DiskMonitorConfig, ProcessWatchConfig};
    use thewatcher::metrics::{
        CpuMetrics, DiskMetrics, LoginMetrics, LoginSession, MemoryMetrics, NetworkMetrics, ProcessInfo,
    };

    fn cpu(usage_percent: f64) -> SystemMetrics {
        SystemMetrics {
            cpu: CpuMetrics {
                usage_percent,
                ..CpuMetrics::default()
            },
            ..SystemMetrics::default()
        }
    }

    fn watched_since(name: &str, since_ms: i64) -> HashMap<String, i64> {
        HashMap::from([(name.to_string(), since_ms)])
    }

    fn keys(history: &History) -> Vec<(&'static str, &str)> {
        history
            .series
            .iter()
            .map(|series| (series.measure.as_str(), series.item.as_str()))
            .collect()
    }

    fn series(history: &History, measure: Measure) -> &Series {
        history
            .series
            .iter()
            .find(|series| series.measure == measure)
            .expect("the series")
    }

    #[test]
    fn given_windows_of_any_length_when_planned_then_samples_and_points_are_bounded_and_no_finer_than_the_interval() {
        // GIVEN an hour, a week and thirty days of 30-second readings
        let hour = Plan::new(0, 3_600_000, 300, 30);
        let week = Plan::new(0, 7 * 86_400_000, 300, 30);
        let month = Plan::new(0, 30 * 86_400_000, 300, 30);

        // WHEN planned
        // THEN the hour and the week keep every reading, and the month is sampled
        assert!(hour.sample_ms < 30_000);
        assert!(week.sample_ms < 30_000);
        assert_eq!(hour.bucket_ms, 30_000);
        assert_eq!(month.sample_ms, 123_435);
        assert_eq!(month.bucket_ms, 8_668_897);
    }

    #[test]
    fn given_a_window_when_split_into_reads_then_they_cover_it_once_and_meet_at_slot_borders() {
        // GIVEN a window that starts and ends inside a slot
        let plan = Plan::new(1_234_567, 98_765_432, 300, 30);

        // WHEN split
        let reads: Vec<(i64, i64)> = plan.reads().collect();

        // THEN the parts follow each other from end to end
        assert_eq!(reads.first().map(|read| read.0), Some(plan.since_ms));
        assert_eq!(reads.last().map(|read| read.1), Some(plan.until_ms));
        for pair in reads.windows(2) {
            assert_eq!(pair[0].1 + 1, pair[1].0);
            assert_eq!(pair[1].0 % plan.sample_ms, 0);
        }
        assert!(reads.len() <= 44, "{} reads", reads.len());
    }

    #[test]
    fn given_readings_when_reduced_then_each_bucket_has_its_average_and_extremes_and_empty_ones_are_left_out() {
        // GIVEN ten-second buckets, the second of them without a reading
        let config = CollectorConfig::default();
        let plan = Plan {
            since_ms: 0,
            until_ms: 30_000,
            points: 3,
            sample_ms: 1,
            bucket_ms: 10_000,
        };
        let mut builder = HistoryBuilder::new(&config, plan, HashMap::new());
        for (time, value) in [(1000, 10.0), (3000, 30.0), (21_000, 50.0), (22_000, f64::NAN)] {
            builder.add(time, &cpu(value));
        }

        // WHEN reduced
        let history = builder.finish();

        // THEN two points are left, and NaN counts for nothing
        assert_eq!(history.times, [2000, 21_500]);
        assert_eq!(
            (history.samples, history.first_ms, history.last_ms),
            (4, Some(1000), Some(22_000))
        );
        let point = |avg, min, max| Some(Point { avg, min, max });
        let cpu = series(&history, Measure::Cpu);
        assert_eq!(cpu.points, [point(20.0, 10.0, 30.0), point(50.0, 50.0, 50.0)]);
        assert_eq!(
            cpu.summary,
            Summary {
                avg: 30.0,
                min: 10.0,
                max: 50.0,
                p95: 50.0,
                last: 50.0
            }
        );
    }

    #[test]
    fn given_a_hundred_readings_when_summarised_then_p95_is_the_95th_smallest() {
        // GIVEN the readings 100 down to 1
        let config = CollectorConfig::default();
        let mut builder = HistoryBuilder::new(&config, Plan::new(0, 100_000, 10, 1), HashMap::new());
        for n in 0..100_i64 {
            builder.add(n * 1000, &cpu((100 - n) as f64));
        }

        // WHEN summarised
        // THEN p95 is 95
        assert_eq!(series(&builder.finish(), Measure::Cpu).summary.p95, 95.0);
    }

    #[test]
    fn given_a_snapshot_of_everything_when_collected_then_only_what_is_monitored_and_reported_has_a_series() {
        // GIVEN a configuration naming one of two disks and a process
        let config = CollectorConfig {
            disks: vec![DiskMonitorConfig {
                mount_point: "/".to_string(),
                ..DiskMonitorConfig::default()
            }],
            processes: vec![ProcessWatchConfig {
                name: "nginx".to_string(),
                ..ProcessWatchConfig::default()
            }],
            ..CollectorConfig::default()
        };
        let disk = |mount_point: &str| DiskMetrics {
            mount_point: mount_point.to_string(),
            usage_percent: 40.0,
            write_bytes_per_sec: 4096,
            ..DiskMetrics::default()
        };
        let network = |interface_name: &str| NetworkMetrics {
            interface_name: interface_name.to_string(),
            bytes_recv_per_sec: 1_000_000,
            is_up: true,
            ..NetworkMetrics::default()
        };
        let session = |username: &str| LoginSession {
            username: username.to_string(),
            ..LoginSession::default()
        };
        let metrics = SystemMetrics {
            memory: MemoryMetrics {
                usage_percent: 50.0,
                swap_total_bytes: 1000,
                swap_used_bytes: 250,
                ..MemoryMetrics::default()
            },
            disks: vec![disk("/"), disk("/boot")],
            networks: vec![network("lo"), network("eth0")],
            top_processes: vec![ProcessInfo {
                name: "nginx".to_string(),
                ..ProcessInfo::default()
            }],
            logins: LoginMetrics {
                available: true,
                sessions: vec![session("alice"), session("alice"), session("bob")],
            },
            ..cpu(10.0)
        };

        // WHEN collected
        let mut builder = HistoryBuilder::new(&config, Plan::new(0, 60_000, 10, 30), watched_since("nginx", 1000));
        builder.add(1000, &metrics);
        let history = builder.finish();

        // THEN /boot, loopback and everything that is always 0 are left out
        assert_eq!(
            keys(&history),
            [
                ("cpu", ""),
                ("memory", ""),
                ("swap", ""),
                ("disk", "/"),
                ("disk_write", "/"),
                ("network", "eth0"),
                ("network_in", "eth0"),
                ("network_out", "eth0"),
                ("process", "nginx"),
                ("logins", ""),
            ]
        );
        assert_eq!(series(&history, Measure::Swap).summary.last, 25.0);
        assert_eq!(series(&history, Measure::NetworkIn).summary.last, 8.0);
        assert_eq!(series(&history, Measure::Logins).summary.last, 2.0);
    }

    #[test]
    fn given_snapshots_that_do_not_know_who_is_logged_in_when_collected_then_logins_have_no_reading_there() {
        // GIVEN a snapshot from an older agent and one that knows no one is logged in
        let config = CollectorConfig::default();
        let mut builder = HistoryBuilder::new(&config, Plan::new(0, 100_000, 100, 1), HashMap::new());
        builder.add(1000, &cpu(1.0));
        let mut known = cpu(1.0);
        known.logins.available = true;
        builder.add(50_000, &known);

        // WHEN reduced
        let history = builder.finish();

        // THEN only the second has a point, at 0
        let logins = series(&history, Measure::Logins);
        assert_eq!(logins.points[0], None);
        assert_eq!(logins.points[1].map(|point| point.max), Some(0.0));
    }

    #[test]
    fn given_any_window_when_cut_then_it_never_has_more_samples_or_points_than_allowed() {
        // GIVEN windows that start and end on and off the borders, and few or many points
        let config = CollectorConfig::default();
        for (since, length) in [
            (0, 60_000),
            (30_000, 60_000),
            (7, 630_000_000),
            (0, 630_000_000),
            (59_999, 3_600_000),
        ] {
            for points in [1, 2, 3, 300] {
                // WHEN a reading a second is reduced, up to and including both ends
                let plan = Plan::new(since, since + length, points, 1);
                let step = (length / 5000).max(1000);
                let mut builder = HistoryBuilder::new(&config, plan, HashMap::new());
                for time in (since..=since + length).step_by(usize::try_from(step).expect("a step")) {
                    builder.add(time, &cpu(1.0));
                }
                let history = builder.finish();

                // THEN neither limit is passed
                let slots = plan.until_ms / plan.sample_ms - plan.since_ms / plan.sample_ms + 1;
                assert!(slots <= MAX_SAMPLES, "{since}+{length}: {slots} samples");
                assert!(
                    history.times.len() <= usize::try_from(points).expect("points"),
                    "{since}+{length}: {} of {points} points",
                    history.times.len()
                );
            }
        }
    }

    #[test]
    fn given_a_process_watched_from_some_time_on_when_collected_then_it_has_no_reading_before_that() {
        // GIVEN a watch that began at 50 s, on a process that was never reported
        let config = CollectorConfig {
            processes: vec![ProcessWatchConfig {
                name: "nginx".to_string(),
                ..ProcessWatchConfig::default()
            }],
            ..CollectorConfig::default()
        };
        let plan = Plan::new(0, 100_000, 100, 1);
        let mut builder = HistoryBuilder::new(&config, plan, watched_since("nginx", 50_000));

        // WHEN snapshots from before and after are collected
        builder.add(1000, &cpu(1.0));
        builder.add(50_000, &cpu(1.0));
        let history = builder.finish();

        // THEN it was missing only once it was looked for
        let process = series(&history, Measure::Process);
        assert_eq!(process.points[0], None);
        assert_eq!(process.points[1].map(|point| point.max), Some(0.0));
    }

    #[test]
    fn given_no_snapshots_when_reduced_then_the_history_is_empty() {
        // GIVEN no snapshots
        // WHEN reduced
        // THEN there is nothing to draw
        let config = CollectorConfig::default();
        let builder = HistoryBuilder::new(&config, Plan::new(0, 1000, 10, 30), HashMap::new());
        assert_eq!(builder.finish(), History::default());
    }
}
