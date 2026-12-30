use crate::error::Error;
use bwk_backoff::Backoff;
use std::time::{Duration, Instant};

const MAX_SLEEP_MS: u64 = 500;

/// Try until there is a value. Only what `attempt` returns as an error stops it early.
pub fn poll<T>(
    timeout: Duration,
    what: &'static str,
    mut attempt: impl FnMut() -> Result<Option<T>, Error>,
) -> Result<T, Error> {
    let deadline = Instant::now() + timeout;
    let mut backoff = Backoff::new_ms(MAX_SLEEP_MS);
    loop {
        if let Some(value) = attempt()? {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout(what));
        }
        backoff.snooze();
    }
}

#[cfg(test)]
mod tests {
    use crate::{error::Error, wait::poll};
    use std::time::Duration;

    #[test]
    fn test_poll() {
        let mut attempts = 0;
        let value = poll(Duration::from_secs(10), "never", || {
            attempts += 1;
            Ok((attempts == 3).then_some(attempts))
        });
        assert_eq!(value.unwrap(), 3);
        assert!(matches!(
            poll::<()>(Duration::ZERO, "waiting", || Ok(None)),
            Err(Error::Timeout("waiting"))
        ));
        assert!(matches!(
            poll::<()>(Duration::from_secs(10), "waiting", || Err(
                Error::DeviceNotFound
            )),
            Err(Error::DeviceNotFound)
        ));
    }
}
