//! How many people this host serves, worked out from the host itself.
//!
//! The server measures its hardware when it starts: the processors it may
//! use, how fast one of them does the server's own work (verifying an
//! Ed25519 signature, which every request costs), and the machine's memory.
//! From these it derives the number of people it serves comfortably, and
//! every limit that bounds its work follows from that number
//! (`Timing::for_people`), so a small host refuses the excess instead of
//! slowing down for everyone, and a large host is not held to a small one's
//! limits.
//!
//! The numbers come from `scripts/check-load.py` on the reference
//! processor: a person who holds a long poll and sends a text every twenty
//! seconds costs the server and its database together about 0.3 percent of
//! one reference core (0.31 with 300 and with 600 such people on two
//! cores), and the server about 0.1 MiB.
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use std::time::{Duration, Instant};

/// Signature verifications per second of one core of the reference
/// processor, measured the way `speed` measures.
pub const REFERENCE_VERIFICATIONS: f64 = 23_000.0;
/// People one reference core serves with about 40 percent of it left
/// free; the half as many again who may connect take about 90 percent.
pub const PEOPLE_PER_CORE: f64 = 200.0;
/// Memory the system, the database and the voice relay keep for
/// themselves, and what one more person may take of the rest.
pub const MEMORY_RESERVED: u64 = 768 << 20;
pub const MEMORY_PER_PERSON: u64 = 2 << 20;
/// Open files a person who may connect takes: the sockets the limiter lets
/// a person hold (`SOCKETS_PER_PERSON`) for each of the one and a half
/// people who may connect per person served.
pub const SOCKETS_PER_PERSON: usize = 4;
/// Open files kept for the listener, the database pool, the voice relay's
/// secret, logs and the like.
pub const DESCRIPTORS_RESERVED: u64 = 256;
/// No host is taken for less than this many people, or for more.
pub const FEWEST: usize = 50;
pub const MOST: usize = 100_000;

/// What the host has.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hardware {
    /// Processors the server may use.
    pub cores: u32,
    /// One of them against the reference core: 1.0 is as fast.
    pub speed: f64,
    /// Memory the server may use in bytes: the machine's, or less if its
    /// control group is limited; 0 when the host did not say.
    pub memory: u64,
    /// Files the server may hold open; 0 when unknown.
    pub descriptors: u64,
    /// Signature verifications per second of one core, measured: `speed`
    /// comes from this very number.
    pub verifications: f64,
}

/// What bounds the number of people.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    Processor,
    Memory,
    /// The files the server may hold open.
    Descriptors,
    /// The operator named the number (`PARANOID_PEOPLE`).
    Operator,
}
impl Bound {
    pub fn name(self) -> &'static str {
        match self {
            Self::Processor => "processor",
            Self::Memory => "memory",
            Self::Descriptors => "descriptors",
            Self::Operator => "operator",
        }
    }
}

/// The people a host serves comfortably, and why not more.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Capacity {
    pub people: usize,
    pub bound: Bound,
    pub hardware: Hardware,
}

impl Capacity {
    /// From the hardware alone.
    pub fn of(hardware: Hardware) -> Self {
        let by_processor = f64::from(hardware.cores.max(1)) * hardware.speed * PEOPLE_PER_CORE;
        // A host that does not tell its memory is judged by its processor.
        let by_memory = if hardware.memory == 0 {
            f64::INFINITY
        } else {
            hardware.memory.saturating_sub(MEMORY_RESERVED) as f64 / MEMORY_PER_PERSON as f64
        };
        let (mut people, mut bound) = if by_memory < by_processor {
            (by_memory, Bound::Memory)
        } else {
            (by_processor, Bound::Processor)
        };
        let by_descriptors = Self::by_descriptors(hardware.descriptors);
        if by_descriptors < people {
            (people, bound) = (by_descriptors, Bound::Descriptors);
        }
        // In tens: a measurement a tenth off does not change what the
        // administrator reads from one start to the next.
        // No host is taken for fewer than FEWEST, except one whose open
        // files would not hold even them.
        let fewest = FEWEST.min(by_descriptors as usize);
        Self {
            people: (people as usize / 10 * 10).clamp(fewest.max(1), MOST),
            bound,
            hardware,
        }
    }

    /// People whose sockets fit into `descriptors` open files, after the
    /// reserve; unbounded when unknown.
    fn by_descriptors(descriptors: u64) -> f64 {
        if descriptors == 0 {
            return f64::INFINITY;
        }
        // The people served and half as many again may connect.
        descriptors.saturating_sub(DESCRIPTORS_RESERVED) as f64 / (SOCKETS_PER_PERSON as f64 * 1.5)
    }

    /// The number the operator named instead.
    /// The open files still bound it: a number the host cannot hold is
    /// lowered to what it can.
    pub fn named(people: usize, hardware: Hardware) -> Self {
        let by_descriptors = Self::by_descriptors(hardware.descriptors);
        if (people as f64) > by_descriptors {
            return Self {
                people: (by_descriptors as usize).clamp(1, MOST),
                bound: Bound::Descriptors,
                hardware,
            };
        }
        Self {
            people: people.clamp(1, MOST),
            bound: Bound::Operator,
            hardware,
        }
    }

    /// Sockets the limiter allows: four for each person who may connect,
    /// at least 256, never beyond the open files left after the reserve.
    pub fn sockets(&self) -> usize {
        let wanted = (self.online() * SOCKETS_PER_PERSON).max(256);
        if self.hardware.descriptors == 0 {
            return wanted;
        }
        wanted.min(
            self.hardware
                .descriptors
                .saturating_sub(DESCRIPTORS_RESERVED)
                .max(16) as usize,
        )
    }

    /// People that may be connected at a time: half as many again as the
    /// host serves comfortably. Beyond it a new phone is refused.
    pub fn online(&self) -> usize {
        self.people + self.people / 2
    }
}

/// An RFC 8032 test signature, in the encoding `verify` takes.
fn sample() -> (String, String) {
    fn base64(hex: &str) -> String {
        let bytes: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or(0))
            .collect();
        STANDARD_NO_PAD.encode(bytes)
    }
    (
        base64("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        base64(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )),
    )
}

/// Signature verifications one core does in a second, as the best of a few
/// short runs: a host that is busy for a moment is not taken for a slow
/// one. Takes `runs` times `slice`.
pub fn verifications(runs: u32, slice: Duration) -> f64 {
    let (key, signature) = sample();
    let mut best = 0f64;
    for _ in 0..runs {
        let began = Instant::now();
        let mut done = 0u32;
        while began.elapsed() < slice {
            for _ in 0..16 {
                if paranoid_key_protocol::verify(&key, b"", &signature).is_ok() {
                    done += 1;
                }
            }
        }
        best = best.max(f64::from(done) / began.elapsed().as_secs_f64());
    }
    best
}

/// One core against the reference core, from `verifications` per second,
/// within sane bounds: a measurement that went wrong must not make the host
/// a tenth or ten times itself.
pub fn speed(verifications: f64) -> f64 {
    let measured = verifications / REFERENCE_VERIFICATIONS;
    if measured.is_finite() && measured > 0.0 {
        measured.clamp(0.2, 4.0)
    } else {
        1.0
    }
}

/// The machine's memory in bytes (`/proc/meminfo`), 0 if unknown.
fn machine_memory() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("MemTotal:"))
                .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
        })
        .map_or(0, |kib| kib * 1024)
}

/// The smallest memory limit of the control group `cgroup` (the text of
/// `/proc/self/cgroup`) and of every group above it, read under `root`
/// (`/sys/fs/cgroup`): `memory.max` of cgroup v2, or
/// `memory.limit_in_bytes` of the v1 memory controller. `None` if no limit
/// applies.
pub fn cgroup_memory(root: &std::path::Path, cgroup: &str) -> Option<u64> {
    let mut limits = Vec::new();
    for line in cgroup.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(_), Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let (base, file) = if controllers.is_empty() {
            (root.to_path_buf(), "memory.max")
        } else if controllers.split(',').any(|c| c == "memory") {
            (root.join("memory"), "memory.limit_in_bytes")
        } else {
            continue;
        };
        let mut dir = base.join(path.trim_start_matches('/'));
        loop {
            if let Some(limit) = std::fs::read_to_string(dir.join(file))
                .ok()
                .and_then(|text| text.trim().parse::<u64>().ok())
            {
                limits.push(limit);
            }
            if dir == base || !dir.pop() || !dir.starts_with(&base) {
                break;
            }
        }
    }
    // v1 writes a page-rounded i64::MAX for "no limit".
    limits.into_iter().filter(|&limit| limit < 1 << 62).min()
}

/// Memory the server may use: the machine's, or its control group's limit
/// if smaller.
fn memory() -> u64 {
    let machine = machine_memory();
    let cgroup = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|text| cgroup_memory(std::path::Path::new("/sys/fs/cgroup"), &text));
    match (machine, cgroup) {
        (0, Some(limit)) => limit,
        (machine, Some(limit)) => machine.min(limit),
        (machine, None) => machine,
    }
}

/// Files the server may hold open, after raising its soft limit to the hard
/// one (a service started with systemd's default soft limit of 1024 may hold
/// many more). 0 if unknown.
pub fn descriptors() -> u64 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit only read and write the struct given.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return 0;
        }
        if limit.rlim_cur < limit.rlim_max {
            let raised = libc::rlimit {
                rlim_cur: limit.rlim_max,
                rlim_max: limit.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                limit.rlim_cur = limit.rlim_max;
            }
        }
    }
    if limit.rlim_cur == libc::RLIM_INFINITY {
        0
    } else {
        limit.rlim_cur
    }
}

/// Measure this host. Takes about a quarter of a second.
pub fn hardware() -> Hardware {
    let verifications = verifications(6, Duration::from_millis(40));
    Hardware {
        cores: std::thread::available_parallelism().map_or(1, |n| n.get() as u32),
        speed: speed(verifications),
        memory: memory(),
        descriptors: descriptors(),
        verifications,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(cores: u32, speed: f64, gib: u64) -> Hardware {
        Hardware {
            cores,
            speed,
            memory: gib << 30,
            descriptors: 0,
            verifications: speed * REFERENCE_VERIFICATIONS,
        }
    }

    #[test]
    fn the_sample_signature_verifies() {
        let (key, signature) = sample();
        assert_eq!(paranoid_key_protocol::verify(&key, b"", &signature), Ok(()));
        assert!(verifications(1, Duration::from_millis(5)) > 0.0);
    }

    #[test]
    fn people_follow_the_processor_until_memory_is_short() {
        // The smallest host people rent: two slow cores, 2 GB.
        let small = Capacity::of(host(2, 0.5, 2));
        assert_eq!((small.people, small.bound), (200, Bound::Processor));
        assert_eq!(small.online(), 300);
        // Twice the cores, twice the people; a faster core, more again.
        assert_eq!(Capacity::of(host(4, 0.5, 8)).people, 400);
        assert_eq!(Capacity::of(host(8, 1.0, 32)).people, 1600);
        // Many cores on little memory: memory decides.
        let lean = Capacity::of(host(16, 1.0, 2));
        assert_eq!((lean.people, lean.bound), (640, Bound::Memory));
        // No host is taken for nobody, and one that hides its memory is
        // judged by its processor.
        assert_eq!(Capacity::of(host(1, 0.2, 1)).people, FEWEST);
        let silent = Capacity::of(Hardware {
            memory: 0,
            ..host(2, 1.0, 0)
        });
        assert_eq!((silent.people, silent.bound), (400, Bound::Processor));
    }

    #[test]
    fn the_operator_names_the_number() {
        let named = Capacity::named(5000, host(2, 0.5, 2));
        assert_eq!((named.people, named.bound), (5000, Bound::Operator));
        assert_eq!(Capacity::named(0, host(2, 0.5, 2)).people, 1);
    }

    #[test]
    fn speed_comes_from_the_measured_sample() {
        assert_eq!(speed(11_500.0), 0.5);
        assert_eq!(speed(0.0), 1.0);
        assert_eq!(speed(1e9), 4.0);
    }

    /// A service left with systemd's soft limit of 1024 open files serves
    /// only the people whose sockets fit; the sockets never pass the files.
    #[test]
    fn open_files_bound_the_people_and_the_sockets() {
        let big = Hardware {
            descriptors: 1024,
            ..host(16, 1.0, 64)
        };
        let capacity = Capacity::of(big);
        assert_eq!((capacity.people, capacity.bound), (120, Bound::Descriptors));
        assert!(capacity.sockets() + DESCRIPTORS_RESERVED as usize <= 1024);
        assert!(capacity.online() * SOCKETS_PER_PERSON <= 1024 - 256);
        // Raised to the usual hard limit, the processor decides again.
        let raised = Capacity::of(Hardware {
            descriptors: 524_288,
            ..big
        });
        assert_eq!((raised.people, raised.bound), (3200, Bound::Processor));
        assert_eq!(raised.sockets(), 4800 * 4);
        // A number the operator names is lowered to what the files hold.
        let named = Capacity::named(5000, big);
        assert_eq!((named.people, named.bound), (128, Bound::Descriptors));
        assert!(named.sockets() <= 1024 - 256);
    }

    /// Very few open files: the floors of 50 people and 256 sockets give
    /// way to what the files hold.
    #[test]
    fn few_open_files_come_before_the_floors() {
        let tight = Capacity::of(Hardware {
            descriptors: 384,
            ..host(16, 1.0, 64)
        });
        assert_eq!((tight.people, tight.bound), (21, Bound::Descriptors));
        assert_eq!((tight.online(), tight.sockets()), (31, 128));
        let hopeless = Capacity::of(Hardware {
            descriptors: 200,
            ..host(16, 1.0, 64)
        });
        assert_eq!((hopeless.people, hopeless.sockets()), (1, 16));
    }

    /// The control group's memory limit counts when it is below the
    /// machine's, also one set on a parent group.
    #[test]
    fn a_control_group_limits_the_memory() {
        let root = std::env::temp_dir().join(format!("cgroup-{}", std::process::id()));
        let service = root.join("system.slice/paranoid-server.service");
        std::fs::create_dir_all(&service).unwrap();
        std::fs::write(service.join("memory.max"), "max\n").unwrap();
        std::fs::write(root.join("system.slice/memory.max"), "2147483648\n").unwrap();
        let v2 = "0::/system.slice/paranoid-server.service\n";
        assert_eq!(cgroup_memory(&root, v2), Some(2 << 30));
        std::fs::write(root.join("system.slice/memory.max"), "max\n").unwrap();
        assert_eq!(cgroup_memory(&root, v2), None);
        // v1: the memory controller's own hierarchy; its "no limit".
        let v1 = root.join("memory/system.slice");
        std::fs::create_dir_all(&v1).unwrap();
        std::fs::write(v1.join("memory.limit_in_bytes"), "9223372036854771712\n").unwrap();
        let line = "7:memory:/system.slice\n3:cpu,cpuacct:/system.slice\n";
        assert_eq!(cgroup_memory(&root, line), None);
        std::fs::write(v1.join("memory.limit_in_bytes"), "1073741824\n").unwrap();
        assert_eq!(cgroup_memory(&root, line), Some(1 << 30));
        std::fs::remove_dir_all(&root).unwrap();
        // Sixteen cores held to 2 GiB serve what 2 GiB serves.
        let held = Capacity::of(Hardware {
            memory: 2 << 30,
            ..host(16, 1.0, 32)
        });
        assert_eq!((held.people, held.bound), (640, Bound::Memory));
    }
}
