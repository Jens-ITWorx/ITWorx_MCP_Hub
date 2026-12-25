//! Same out-of-process cgroup sampler for both servers.
use std::{
    fs, thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
fn field(file: &str, key: &str) -> u64 {
    let s = fs::read_to_string(format!("/sys/fs/cgroup/{file}")).unwrap();
    if key.is_empty() {
        return s.trim().parse().unwrap();
    }
    s.lines()
        .find_map(|line| {
            let (k, v) = line.split_once(' ')?;
            if k == key {
                v.parse().ok()
            } else {
                None
            }
        })
        .unwrap()
}
fn main() {
    loop {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        println!(
            "{} {} {} {} {} {} {} {}",
            t,
            field("memory.current", ""),
            field("memory.stat", "inactive_file"),
            field("memory.peak", ""),
            field("memory.swap.current", ""),
            field("cpu.stat", "usage_usec"),
            field("cpu.stat", "user_usec"),
            field("cpu.stat", "system_usec")
        );
        thread::sleep(Duration::from_millis(100));
    }
}
