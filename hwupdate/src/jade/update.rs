//! The update, as `ota()` of `update_jade_fw.py` in the Jade repository does it.

use crate::{
    error::Error,
    jade::{
        compare,
        releases::{FirmwareServer, Release},
        Hardware, Jade, INFO_TIMEOUT,
    },
    update::{finish, Confirmation, Event, Outcome, Stage, UpdateOptions},
};
use bitcoin::{hashes::Hash, Network};
use bwk_backoff::Backoff;
use bwk_hwi::jade::{
    self,
    api::{GetInfoResponse, JadeNetworks, JadeState},
    SerialTransport,
};
use std::{
    cmp::Ordering,
    thread,
    time::{Duration, Instant},
};

/// For the requests that wait for the user.
const USER_TIMEOUT: Duration = Duration::from_secs(600);
/// For the others: the device erases or checks its flash during some of them.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// How long to wait for the device after the update.
struct Restart {
    /// The device still runs the previous firmware for a few seconds after its last reply.
    delay: Duration,
    timeout: Duration,
    /// Short, as a request sent while the device starts is lost.
    info_timeout: Duration,
}

const RESTART: Restart = Restart {
    delay: Duration::from_secs(5),
    timeout: Duration::from_secs(90),
    info_timeout: Duration::from_secs(2),
};

impl Jade {
    /// Install the latest firmware with the same config. The user has to unlock the device and to
    /// confirm the update on it.
    pub fn update(
        &self,
        options: &UpdateOptions,
        on_event: impl FnMut(Event),
    ) -> Result<Outcome, Error> {
        self.update_from(&FirmwareServer::default(), &RESTART, options, on_event)
    }

    fn update_from(
        &self,
        server: &FirmwareServer,
        restart: &Restart,
        options: &UpdateOptions,
        mut on_event: impl FnMut(Event),
    ) -> Result<Outcome, Error> {
        let result = self.install_latest(server, restart, options, &mut on_event);
        finish(result, &mut on_event)
    }

    fn install_latest(
        &self,
        server: &FirmwareServer,
        restart: &Restart,
        options: &UpdateOptions,
        on_event: &mut impl FnMut(Event),
    ) -> Result<Outcome, Error> {
        let device = self.open()?;
        let info = device.get_info_with_timeout(INFO_TIMEOUT)?;
        let hardware = Hardware::new(&info)?;
        let max_chunk = max_chunk(&info)?;
        if info.jade_state == JadeState::Temp {
            return Err(Error::Unsupported(
                "updating a Jade with a temporary wallet loaded, restart it first".to_string(),
            ));
        }

        on_event(Event::FetchingReleases);
        let release = server.latest(&hardware.target, &hardware.config)?;
        if !options.force {
            match compare(&info.jade_version, release.version) {
                Some(Ordering::Less) => {}
                Some(Ordering::Equal) => {
                    return Ok(Outcome::AlreadyUpToDate {
                        version: info.jade_version,
                    })
                }
                Some(Ordering::Greater) | None => {
                    return Err(Error::Downgrade {
                        installed: info.jade_version,
                        latest: release.version.to_string(),
                    })
                }
            }
        }
        on_event(Event::Updating {
            model: hardware.name(),
            installed: Some(info.jade_version.clone()),
            latest: release.version.to_string(),
        });
        on_event(Event::Downloading {
            version: release.version.to_string(),
            intermediate: false,
        });
        let firmware = server.download(&release)?;

        let other_ports = Jade::list()?;
        let device = unlock(device, &info, on_event)?;
        install(&device, &release, &firmware, max_chunk, on_event)?;
        // The system gives another name to a port still open when the device comes back.
        drop(device);

        on_event(Event::WaitingForReboot);
        self.wait_for_restart(&info, &other_ports, &release, restart)
    }

    /// `known_ports` were there before the update: except ours, they are other devices.
    fn wait_for_restart(
        &self,
        before: &GetInfoResponse,
        known_ports: &[Jade],
        release: &Release,
        restart: &Restart,
    ) -> Result<Outcome, Error> {
        thread::sleep(restart.delay);
        let deadline = Instant::now() + restart.timeout;
        let mut backoff = Backoff::new_ms(20);
        let mut running = None;
        while Instant::now() < deadline {
            running = self.find_restarted(before, known_ports, restart.info_timeout);
            if let Some(version) = &running {
                if compare(version, release.version) == Some(Ordering::Equal) {
                    return Ok(Outcome::Updated {
                        version: version.clone(),
                    });
                }
            }
            backoff.snooze();
        }
        match running {
            Some(version) => Err(Error::NotUpdated(version)),
            None => Ok(Outcome::Unverified {
                version: release.version.to_string(),
            }),
        }
    }

    /// The version the device runs, `None` if it is not back: any failure is expected meanwhile.
    fn find_restarted(
        &self,
        before: &GetInfoResponse,
        known_ports: &[Jade],
        timeout: Duration,
    ) -> Option<String> {
        let new_ports = Jade::list()
            .into_iter()
            .flatten()
            .filter(|jade| jade != self && !known_ports.contains(jade));
        [self.clone()]
            .into_iter()
            .chain(new_ports)
            .find_map(|jade| {
                let info = jade.open().ok()?.get_info_with_timeout(timeout).ok()?;
                is_same_device(before, &info, jade == *self).then_some(info.jade_version)
            })
    }
}

/// The firmwares that do not tell the id of their chip are only looked for on the same port.
fn is_same_device(before: &GetInfoResponse, after: &GetInfoResponse, same_port: bool) -> bool {
    match &before.efusemac {
        Some(mac) => after.efusemac.as_ref() == Some(mac),
        None => same_port,
    }
}

fn max_chunk(info: &GetInfoResponse) -> Result<usize, Error> {
    match info.jade_ota_max_chunk {
        None | Some(0) => Err(Error::Unsupported(
            "a Jade that does not tell the size of the chunks it takes".to_string(),
        )),
        Some(size) => Ok(size as usize),
    }
}

fn unlock(
    device: jade::Jade<SerialTransport>,
    info: &GetInfoResponse,
    on_event: &mut impl FnMut(Event),
) -> Result<jade::Jade<SerialTransport>, Error> {
    if matches!(info.jade_state, JadeState::Ready | JadeState::Uninit) {
        return Ok(device);
    }
    let device = device.with_network(match info.jade_networks {
        JadeNetworks::Test => Network::Testnet,
        JadeNetworks::Main | JadeNetworks::All => Network::Bitcoin,
    });
    on_event(Event::Unlock);
    device.auth_with_timeout(USER_TIMEOUT)?;
    Ok(device)
}

fn install(
    device: &jade::Jade<SerialTransport>,
    release: &Release,
    firmware: &[u8],
    max_chunk: usize,
    on_event: &mut impl FnMut(Event),
) -> Result<(), Error> {
    let too_big = |_| Error::InvalidFirmware(format!("{} bytes", firmware.len()));
    device.ota(
        release.size,
        u32::try_from(firmware.len()).map_err(too_big)?,
        release.file_hash.as_byte_array(),
        release.firmware_hash.as_byte_array(),
        REQUEST_TIMEOUT,
    )?;

    let hash = release.firmware_hash.to_string();
    on_event(Event::Confirm {
        reason: Confirmation::Update,
        compare: Some(hash.clone()),
    });
    let mut done = 0;
    for chunk in firmware.chunks(max_chunk) {
        // The device asks the user once it has read the header of the firmware.
        device.ota_data(chunk, USER_TIMEOUT)?;
        if done == 0 {
            on_event(Event::Installing {
                version: release.version.to_string(),
                intermediate: false,
                hash: Some(hash.clone()),
            });
        }
        done += chunk.len();
        on_event(Event::Progress {
            stage: Stage::Firmware,
            done: done as u64,
            total: firmware.len() as u64,
        });
    }
    device.ota_complete(REQUEST_TIMEOUT)?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use crate::{
        error::Error,
        http::Client,
        jade::{
            releases::FirmwareServer,
            update::{is_same_device, Restart},
            Jade,
        },
        update::{Confirmation, Event, Outcome, Stage, UpdateOptions},
    };
    use bitcoin::hashes::{sha256, Hash};
    use bwk_hwi::jade::api::{self, GetInfoResponse, JadeNetworks, JadeState};
    use serde_cbor::Value;
    use serialport::{SerialPort, TTYPort};
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        thread::{self, JoinHandle},
        time::Duration,
    };

    const FIRMWARE: &[u8] = b"compressed";
    const FIRMWARE_SIZE: u32 = 100;
    const MAC: &str = "A1B2C3D4E5F6";
    const RESTART: Restart = Restart {
        delay: Duration::ZERO,
        timeout: Duration::from_secs(1),
        info_timeout: Duration::from_millis(200),
    };

    fn info(version: &str, jade_state: JadeState) -> GetInfoResponse {
        GetInfoResponse {
            jade_version: version.to_string(),
            jade_state,
            jade_networks: JadeNetworks::Main,
            board_type: Some("JADE_V2".to_string()),
            jade_config: Some("BLE".to_string()),
            jade_features: Some("SB".to_string()),
            jade_ota_max_chunk: Some(4),
            efusemac: Some(MAC.to_string()),
        }
    }

    /// A device behind a pseudo terminal.
    struct FakeJade {
        jade: Jade,
        stop: Arc<AtomicBool>,
        thread: JoinHandle<Received>,
    }

    #[derive(Default)]
    struct Received {
        /// Without the requests for the version.
        methods: Vec<String>,
        firmware: Vec<u8>,
        ota: Option<Value>,
    }

    struct Script {
        before: GetInfoResponse,
        /// What runs after the update, `None` if the device does not come back.
        after: Option<GetInfoResponse>,
        /// The answer to this method is an error.
        fails: Option<(&'static str, i32)>,
    }

    impl Script {
        fn new(before: GetInfoResponse, after: Option<GetInfoResponse>) -> Self {
            Self {
                before,
                after,
                fails: None,
            }
        }
    }

    impl FakeJade {
        fn start(script: Script) -> Self {
            let (mut master, slave) = TTYPort::pair().unwrap();
            let jade = Jade {
                port: slave.name().unwrap(),
            };
            master.set_timeout(Duration::from_millis(10)).unwrap();
            // It would keep the port for itself.
            drop(slave);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_cloned = stop.clone();
            let thread = thread::spawn(move || run(script, master, &stop_cloned));
            Self { jade, stop, thread }
        }

        fn stop(self) -> Received {
            self.stop.store(true, Ordering::Relaxed);
            self.thread.join().unwrap()
        }
    }

    fn run(script: Script, mut master: TTYPort, stop: &AtomicBool) -> Received {
        let mut received = Received::default();
        let mut buf = Vec::new();
        let mut chunk = [0; 1024];
        let mut running = Some(&script.before);
        while !stop.load(Ordering::Relaxed) {
            match master.read(&mut chunk) {
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                // Nothing sent, or nobody has the port open.
                Err(_) => thread::sleep(Duration::from_millis(1)),
            }
            let Some(request) = take_request(&mut buf) else {
                continue;
            };
            let Some(info) = running else {
                continue;
            };
            let Some(Value::Text(method)) = field(&request, "method") else {
                panic!("no method in {request:?}");
            };
            let result = match method.as_str() {
                "get_version_info" => serde_cbor::value::to_value(info).unwrap(),
                "ota_data" => {
                    let Some(Value::Bytes(data)) = field(&request, "params") else {
                        panic!("no data in {request:?}");
                    };
                    received.firmware.extend(data);
                    Value::Bool(true)
                }
                "ota" => {
                    received.ota = field(&request, "params");
                    Value::Bool(true)
                }
                _ => Value::Bool(true),
            };
            let error = script
                .fails
                .filter(|(failing, _)| *failing == method)
                .map(|(_, code)| api::Error {
                    code,
                    message: Some("failed".to_string()),
                    data: None,
                });
            let Some(Value::Text(id)) = field(&request, "id") else {
                panic!("no id in {request:?}");
            };
            let reply = api::Response {
                id,
                seqlen: None,
                seqnum: None,
                result: error.is_none().then_some(result),
                error,
            };
            master
                .write_all(&serde_cbor::to_vec(&reply).unwrap())
                .unwrap();
            if method == "ota_complete" {
                running = script.after.as_ref();
            }
            if method != "get_version_info" {
                received.methods.push(method);
            }
        }
        received
    }

    fn take_request(buf: &mut Vec<u8>) -> Option<Value> {
        let mut requests = serde_cbor::Deserializer::from_slice(buf).into_iter::<Value>();
        let request = requests.next()?.ok()?;
        let len = requests.byte_offset();
        buf.drain(..len);
        Some(request)
    }

    fn field(map: &Value, name: &str) -> Option<Value> {
        let Value::Map(map) = map else {
            panic!("not a map: {map:?}");
        };
        map.get(&Value::Text(name.to_string())).cloned()
    }

    fn firmware_hash() -> sha256::Hash {
        sha256::Hash::hash(b"uncompressed")
    }

    /// Publishes the version 1.0.41 for the Jade Plus, with `file` as its firmware.
    fn serve(file: &'static [u8]) -> FirmwareServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let index = format!(
            r#"{{"stable": {{"full": [{{"filename": "fw.bin", "version": "1.0.41",
                "config": "ble", "fwsize": {FIRMWARE_SIZE}, "cmphash": "{}", "fwhash": "{}"}}]}}}}"#,
            sha256::Hash::hash(FIRMWARE),
            firmware_hash()
        );
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let request: Vec<String> = BufReader::new(stream.try_clone().unwrap())
                    .lines()
                    .map(|line| line.unwrap())
                    .take_while(|line| !line.is_empty())
                    .collect();
                let (status, body) = match request[0].as_str() {
                    "GET /jade2.0/index.json HTTP/1.1" => ("200 OK", index.as_bytes()),
                    "GET /jade2.0/fw.bin HTTP/1.1" => ("200 OK", file),
                    _ => ("404 Not Found", &b""[..]),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(&[head.as_bytes(), body].concat()).unwrap();
            }
        });
        FirmwareServer::new(Client::new_insecure(), url)
    }

    struct Run {
        result: Result<Outcome, Error>,
        events: Vec<Event>,
        received: Received,
    }

    fn update_with(script: Script, file: &'static [u8], force: bool) -> Run {
        let fake = FakeJade::start(script);
        let options = UpdateOptions {
            force,
            ..UpdateOptions::default()
        };
        let mut events = Vec::new();
        let result = fake
            .jade
            .update_from(&serve(file), &RESTART, &options, |event| events.push(event));
        Run {
            result,
            events,
            received: fake.stop(),
        }
    }

    fn update(script: Script) -> Run {
        update_with(script, FIRMWARE, false)
    }

    fn updated(state: JadeState) -> Script {
        Script::new(
            info("1.0.36", state),
            Some(info("1.0.41", JadeState::Locked)),
        )
    }

    #[test]
    fn test_update() {
        let run = update(updated(JadeState::Locked));
        let version = "1.0.41".to_string();
        assert_eq!(
            run.result.unwrap(),
            Outcome::Updated {
                version: version.clone()
            }
        );
        let hash = Some(firmware_hash().to_string());
        let progress = |done| Event::Progress {
            stage: Stage::Firmware,
            done,
            total: 10,
        };
        assert_eq!(
            run.events,
            [
                Event::FetchingReleases,
                Event::Updating {
                    model: "Jade Plus (BLE)".to_string(),
                    installed: Some("1.0.36".to_string()),
                    latest: version.clone(),
                },
                Event::Downloading {
                    version: version.clone(),
                    intermediate: false,
                },
                Event::Unlock,
                Event::Confirm {
                    reason: Confirmation::Update,
                    compare: hash.clone(),
                },
                Event::Installing {
                    version,
                    intermediate: false,
                    hash,
                },
                progress(4),
                progress(8),
                progress(10),
                Event::WaitingForReboot,
                Event::Done,
            ]
        );
        assert_eq!(
            run.received.methods,
            [
                "auth_user",
                "ota",
                "ota_data",
                "ota_data",
                "ota_data",
                "ota_complete"
            ]
        );
        assert_eq!(run.received.firmware, FIRMWARE);
        let ota = run.received.ota.unwrap();
        assert_eq!(field(&ota, "fwsize"), Some(Value::Integer(100)));
        assert_eq!(field(&ota, "cmpsize"), Some(Value::Integer(10)));
        assert_eq!(
            field(&ota, "fwhash"),
            Some(Value::Bytes(firmware_hash().to_byte_array().to_vec()))
        );
    }

    #[test]
    fn test_unlocked_only_if_needed() {
        for (state, unlocked) in [
            (JadeState::Ready, false),
            (JadeState::Uninit, false),
            (JadeState::Unsaved, true),
        ] {
            let run = update(updated(state));
            assert!(matches!(run.result, Ok(Outcome::Updated { .. })));
            assert_eq!(run.events.contains(&Event::Unlock), unlocked);
            assert_eq!(run.received.methods[0] == "auth_user", unlocked);
        }
    }

    #[test]
    fn test_nothing_sent_without_an_update() {
        let run = update(Script::new(info("1.0.41", JadeState::Locked), None));
        assert_eq!(
            run.result.unwrap(),
            Outcome::AlreadyUpToDate {
                version: "1.0.41".to_string()
            }
        );
        assert_eq!(run.events, [Event::FetchingReleases, Event::Done]);
        assert!(run.received.methods.is_empty());

        for version in ["1.0.42", "1.0.41-beta2", "unknown"] {
            let run = update(Script::new(info(version, JadeState::Locked), None));
            assert!(matches!(
                run.result,
                Err(Error::Downgrade { installed, latest })
                    if installed == version && latest == "1.0.41"
            ));
            assert!(run.received.methods.is_empty());
        }

        let mut no_chunk = info("1.0.36", JadeState::Locked);
        no_chunk.jade_ota_max_chunk = Some(0);
        for before in [info("1.0.36", JadeState::Temp), no_chunk] {
            let run = update(Script::new(before, None));
            assert!(matches!(run.result, Err(Error::Unsupported(_))));
            assert!(run.events.is_empty());
            assert!(run.received.methods.is_empty());
        }
    }

    #[test]
    fn test_force() {
        let script = Script::new(
            info("1.0.42", JadeState::Ready),
            Some(info("1.0.41", JadeState::Locked)),
        );
        let run = update_with(script, FIRMWARE, true);
        assert!(matches!(run.result, Ok(Outcome::Updated { version }) if version == "1.0.41"));
    }

    #[test]
    fn test_wrong_file() {
        let run = update_with(updated(JadeState::Locked), b"compresseD", false);
        assert!(matches!(run.result, Err(Error::WrongHash { .. })));
        assert!(run.received.methods.is_empty());
    }

    #[test]
    fn test_refused_on_device() {
        for (method, sent) in [("auth_user", 0), ("ota", 0), ("ota_data", 4)] {
            let mut script = updated(JadeState::Locked);
            script.fails = Some((method, api::ErrorCode::UserCancelled as i32));
            let run = update(script);
            assert!(matches!(run.result, Err(Error::RefusedOnDevice)));
            assert_eq!(run.received.methods.last().unwrap(), method);
            assert_eq!(run.received.firmware.len(), sent);
            assert!(!run.events.contains(&Event::WaitingForReboot));
        }
    }

    #[test]
    fn test_firmware_rejected() {
        let mut script = updated(JadeState::Locked);
        script.fails = Some(("ota_complete", api::ErrorCode::InternalError as i32));
        let run = update(script);
        assert!(matches!(run.result, Err(Error::Device(message)) if message == "failed"));
        assert!(!run.events.contains(&Event::WaitingForReboot));
    }

    #[test]
    fn test_still_runs_the_previous_version() {
        let run = update(Script::new(
            info("1.0.36", JadeState::Locked),
            Some(info("1.0.36", JadeState::Locked)),
        ));
        assert!(matches!(run.result, Err(Error::NotUpdated(version)) if version == "1.0.36"));
        assert!(!run.events.contains(&Event::Done));
    }

    #[test]
    fn test_not_verified() {
        let mut other = info("1.0.41", JadeState::Locked);
        other.efusemac = Some("000000000000".to_string());
        // The device does not come back, or another one does on its port.
        for after in [None, Some(other)] {
            let run = update(Script::new(info("1.0.36", JadeState::Locked), after));
            assert_eq!(
                run.result.unwrap(),
                Outcome::Unverified {
                    version: "1.0.41".to_string()
                }
            );
            assert_eq!(run.events.last(), Some(&Event::Done));
        }
    }

    #[test]
    fn test_is_same_device() {
        let with_mac = |mac: Option<&str>| {
            let mut info = info("1.0.36", JadeState::Locked);
            info.efusemac = mac.map(str::to_string);
            info
        };
        for (before, after, same_port, same_device) in [
            (Some(MAC), Some(MAC), false, true),
            (Some(MAC), Some("000000000000"), true, false),
            (Some(MAC), None, true, false),
            (None, Some(MAC), true, true),
            (None, Some(MAC), false, false),
        ] {
            assert_eq!(
                is_same_device(&with_mac(before), &with_mac(after), same_port),
                same_device
            );
        }
    }

    #[test]
    fn test_info_and_check() {
        let fake = FakeJade::start(Script::new(info("1.0.36", JadeState::Locked), None));
        let device = fake.jade.info().unwrap();
        assert_eq!(device.model, "Jade Plus (BLE)");
        assert_eq!(device.version.as_deref(), Some("1.0.36"));
        assert_eq!(
            (device.initialized, device.locked),
            (Some(true), Some(true))
        );

        let check = fake.jade.check_from(&serve(FIRMWARE)).unwrap();
        assert_eq!(check.installed.as_deref(), Some("1.0.36"));
        assert_eq!(check.latest, "1.0.41");
        assert_eq!(check.update_available, Some(true));
        assert_eq!(check.hash, Some(firmware_hash().to_string()));
        assert!(fake.stop().methods.is_empty());
    }
}
