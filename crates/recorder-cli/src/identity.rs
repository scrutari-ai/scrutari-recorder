use std::env;
use std::time::{SystemTime, UNIX_EPOCH};

use recorder_core::time::Timestamp;

const MAX_NAME_BYTES: usize = 255;

pub(crate) fn now() -> Timestamp {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis());
    Timestamp::from_unix_millis(u64::try_from(millis).unwrap_or(u64::MAX))
}

pub(crate) fn user_name() -> String {
    let from_environment = ["USER", "LOGNAME"]
        .iter()
        .find_map(|name| env::var(name).ok().filter(|value| !value.is_empty()));
    let name =
        from_environment.unwrap_or_else(|| format!("uid:{}", rustix::process::geteuid().as_raw()));
    name.chars().take(MAX_NAME_BYTES).collect()
}

pub(crate) fn host_name() -> String {
    let name = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    name.chars().take(MAX_NAME_BYTES).collect()
}

#[cfg(test)]
mod tests {
    use super::{host_name, now, user_name};

    #[test]
    fn the_machine_reports_a_time_a_user_and_a_host() {
        assert!(now().unix_millis() > 1_700_000_000_000);
        assert_ne!(user_name(), "");
        assert_ne!(host_name(), "");
    }
}
