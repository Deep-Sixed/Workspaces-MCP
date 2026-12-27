//! How much memory and processor time this computer has left. Asked before a
//! worker starts, never while the controller is idle.

use crate::config::Limits;
use std::fs;
use std::time::{Duration, Instant};

/// A new worker has not yet used all the memory it may take.
pub const GROWING: Duration = Duration::from_secs(30);
/// How long to watch the processor before judging it.
const WATCH: Duration = Duration::from_millis(200);
const OUTDATED: Duration = Duration::from_secs(2);

#[derive(Debug, PartialEq)]
pub enum Room {
    Enough,
    /// Stopping an idle worker would help.
    NoMemory,
    /// Busy, or not watched for long enough.
    NoCpu,
}

/// Processor time since the computer started, in ticks.
#[derive(Clone, Copy)]
struct Ticks {
    idle: u64,
    total: u64,
}

#[derive(Default)]
pub struct Host {
    watched: Option<(Instant, Ticks)>,
}

impl Host {
    /// Whether one more worker fits. `growing` counts recent workers, and
    /// `workers` counts all of them.
    pub fn room(&mut self, limits: &Limits, growing: usize, workers: usize) -> Room {
        let needed = u64::from(limits.worker_memory_mib) * (growing as u64 + 1)
            + u64::from(limits.memory_reserve_mib);
        if limits.memory_reserve_mib > 0 {
            let info = fs::read_to_string("/proc/meminfo").unwrap_or_default();
            if available_mib(&info).is_none_or(|free| free < needed) {
                return Room::NoMemory;
            }
        }
        // A busy processor only slows a worker down, so one may always run.
        if limits.cpu_reserve_percent > 0 && workers > 0 {
            let text = fs::read_to_string("/proc/stat").unwrap_or_default();
            let Some(now) = ticks(&text) else {
                return Room::NoCpu;
            };
            let idle = match self.watched {
                Some((at, _)) if at.elapsed() < WATCH => None,
                Some((at, before)) if at.elapsed() < OUTDATED => {
                    self.watched = Some((Instant::now(), now));
                    idle_percent(before, now)
                }
                _ => {
                    self.watched = Some((Instant::now(), now));
                    None
                }
            };
            if idle.is_none_or(|idle| idle < u64::from(limits.cpu_reserve_percent)) {
                return Room::NoCpu;
            }
        }
        Room::Enough
    }

    /// The next answer must include the load of the worker that starts now.
    pub fn started(&mut self) {
        self.watched = None;
    }
}

fn available_mib(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?;
    let kib: u64 = line.split_whitespace().next()?.parse().ok()?;
    Some(kib / 1024)
}

fn ticks(stat: &str) -> Option<Ticks> {
    let line = stat.lines().next()?.strip_prefix("cpu ")?;
    // user, nice, system, idle, iowait, irq, softirq, steal. The guest times
    // after these are already part of user and nice.
    let times: Vec<u64> = line
        .split_whitespace()
        .take(8)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    Some(Ticks {
        idle: times.get(3)? + times.get(4)?,
        total: times.iter().sum(),
    })
}

fn idle_percent(before: Ticks, now: Ticks) -> Option<u64> {
    let total = now.total.checked_sub(before.total).filter(|t| *t > 0)?;
    // The kernel may correct iowait downwards.
    Some(now.idle.saturating_sub(before.idle) * 100 / total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_kernels_numbers() {
        let info = "MemTotal:  4096000 kB\nMemFree: 1 kB\nMemAvailable:  2048000 kB\n";
        assert_eq!(available_mib(info), Some(2000));
        assert_eq!(available_mib("MemTotal: 1 kB\n"), None);
        let before = ticks("cpu  100 0 100 700 100 0 0 0 50 0\ncpu0 1 1 1 1\n").unwrap();
        let now = ticks("cpu  160 0 100 730 110 0 0 0 90 0\n").unwrap();
        assert_eq!(idle_percent(before, now), Some(40));
        assert_eq!(idle_percent(now, before), None);
        assert!(ticks("cpu  1 2 x 4 5\n").is_none() && ticks("").is_none());
    }

    #[test]
    fn reserves_are_kept() {
        let mut host = Host::default();
        let mut limits = Limits {
            memory_reserve_mib: 1,
            worker_memory_mib: 1,
            ..Limits::default()
        };
        assert_eq!(host.room(&limits, 0, 0), Room::Enough);
        // Workers that started a moment ago count in full.
        assert_eq!(host.room(&limits, usize::MAX >> 32, 1), Room::NoMemory);
        limits.memory_reserve_mib = 1024 * 1024 * 64;
        assert_eq!(host.room(&limits, 0, 0), Room::NoMemory);
        limits.memory_reserve_mib = 0;
        assert_eq!(host.room(&limits, 0, 0), Room::Enough);
        // The first worker may start on a busy computer. Others are measured.
        limits.cpu_reserve_percent = 90;
        assert_eq!(host.room(&limits, 0, 0), Room::Enough);
        assert_eq!(host.room(&limits, 0, 1), Room::NoCpu);
    }
}
