use std::{
    collections::BTreeMap,
    env,
    io::{self, BufWriter, Write},
    net::SocketAddr,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
    thread,
};

use bitcoin::{Amount, Network};
use bwk_qscan::{bootstrap, db, script::OutputType, sync};

const USAGE: &str = "usage:
  qscan bootstrap --snapshot <file> --peer <addr:port> --db <path> [--blocks-dir <datadir/blocks>] [--workers <n>] [--tmp <dir>]
  qscan sync --peer <addr:port> --db <path> [--cache-mb <n>] [--workers <n>] [--lookahead <n>]
  qscan report --db <path>
  qscan dump --db <path>";

const DEFAULT_CACHE_MB: usize = 2048;
const DEFAULT_LOOKAHEAD: usize = 256;
const MIB: usize = 1024 * 1024;

// Set by SIGINT: the sync writes what it has and returns.
static STOP: AtomicBool = AtomicBool::new(false);

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("{USAGE}")]
    Usage,
    #[error("missing value for {0}")]
    MissingValue(String),
    #[error("unknown option {0}")]
    UnknownOption(String),
    #[error("invalid peer address {0}")]
    InvalidPeer(String),
    #[error("{0} must be a positive number, got {1}")]
    InvalidCount(String, String),
    #[error("missing {0}")]
    MissingOption(&'static str),
    #[error("{0}")]
    Db(#[from] db::Error),
    #[error("{0}")]
    Sync(#[from] sync::Error),
    #[error("{0}")]
    Bootstrap(#[from] bootstrap::Error),
    #[error("{0}")]
    Io(#[from] io::Error),
}

#[derive(Default)]
struct Options {
    peer: Option<SocketAddr>,
    db: Option<PathBuf>,
    cache_mb: Option<NonZeroUsize>,
    workers: Option<NonZeroUsize>,
    lookahead: Option<NonZeroUsize>,
    snapshot: Option<PathBuf>,
    blocks_dir: Option<PathBuf>,
    tmp: Option<PathBuf>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, Error> {
        let mut options = Self::default();
        let mut args = args.iter();
        while let Some(flag) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| Error::MissingValue(flag.clone()))?;
            match flag.as_str() {
                "--peer" => {
                    let peer = value
                        .parse()
                        .map_err(|_| Error::InvalidPeer(value.clone()))?;
                    options.peer = Some(peer);
                }
                "--db" => options.db = Some(PathBuf::from(value)),
                "--cache-mb" => options.cache_mb = Some(parse_count(flag, value)?),
                "--workers" => options.workers = Some(parse_count(flag, value)?),
                "--lookahead" => options.lookahead = Some(parse_count(flag, value)?),
                "--snapshot" => options.snapshot = Some(PathBuf::from(value)),
                "--blocks-dir" => options.blocks_dir = Some(PathBuf::from(value)),
                "--tmp" => options.tmp = Some(PathBuf::from(value)),
                _ => return Err(Error::UnknownOption(flag.clone())),
            }
        }
        Ok(options)
    }

    fn db_path(&self) -> Result<&PathBuf, Error> {
        self.db.as_ref().ok_or(Error::MissingOption("--db"))
    }

    fn open_db(&self) -> Result<db::Db, Error> {
        Ok(db::Db::open(self.db_path()?)?)
    }

    fn peer(&self) -> Result<SocketAddr, Error> {
        self.peer.ok_or(Error::MissingOption("--peer"))
    }

    fn workers(&self) -> Result<usize, Error> {
        Ok(match self.workers {
            Some(workers) => workers,
            None => thread::available_parallelism()?,
        }
        .get())
    }

    fn sync_config(&self) -> Result<sync::Config, Error> {
        Ok(sync::Config {
            peer: self.peer()?,
            network: Network::Bitcoin,
            cache_bytes: self.cache_mb.map_or(DEFAULT_CACHE_MB, NonZeroUsize::get) * MIB,
            workers: self.workers()?,
            lookahead: self.lookahead.map_or(DEFAULT_LOOKAHEAD, NonZeroUsize::get),
        })
    }

    fn bootstrap_config(&self) -> Result<bootstrap::Config, Error> {
        let source = match &self.blocks_dir {
            Some(dir) => bootstrap::Source::BlockFiles(dir.clone()),
            None => bootstrap::Source::Peer,
        };
        // The run files go next to the db unless told otherwise.
        let tmp = match &self.tmp {
            Some(tmp) => tmp.clone(),
            None => self
                .db_path()?
                .parent()
                .map_or_else(PathBuf::new, Path::to_path_buf),
        };
        Ok(bootstrap::Config {
            peer: self.peer()?,
            network: Network::Bitcoin,
            source,
            workers: self.workers()?,
            tmp,
        })
    }
}

fn parse_count(flag: &str, value: &str) -> Result<NonZeroUsize, Error> {
    value
        .parse()
        .map_err(|_| Error::InvalidCount(flag.to_string(), value.to_string()))
}

extern "C" fn on_sigint(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn catch_sigint() {
    // SAFETY: the handler only stores to an atomic, which is signal safe.
    unsafe {
        libc::signal(libc::SIGINT, on_sigint as libc::sighandler_t);
    }
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), Error> {
    let (command, args) = args.split_first().ok_or(Error::Usage)?;
    let options = Options::parse(args)?;
    match command.as_str() {
        "sync" => {
            let config = options.sync_config()?;
            catch_sigint();
            let written = sync::sync(&config, options.db_path()?, &STOP)?;
            if STOP.load(Ordering::Relaxed) {
                log::info!("interrupted");
            }
            log::info!("wrote {written} blocks");
            report(&options.open_db()?)
        }
        "bootstrap" => {
            let config = options.bootstrap_config()?;
            let snapshot = options
                .snapshot
                .as_ref()
                .ok_or(Error::MissingOption("--snapshot"))?;
            let tip = bootstrap::bootstrap(&config, snapshot, options.db_path()?)?;
            log::info!("bootstrapped to height {} ({})", tip.height, tip.hash);
            report(&options.open_db()?)
        }
        "report" => report(&options.open_db()?),
        "dump" => dump(&options.open_db()?),
        _ => Err(Error::Usage),
    }
}

#[derive(Default)]
struct Tally {
    count: u64,
    total: Amount,
}

impl Tally {
    fn add(&mut self, amount: Amount) {
        self.count += 1;
        self.total += amount;
    }
}

fn report(db: &db::Db) -> Result<(), Error> {
    let height = db.tip()?.map_or(0, |tip| tip.height);
    let mut all = Tally::default();
    let mut by_type = BTreeMap::<OutputType, Tally>::new();
    db.for_each_exposed(|_, coin| {
        all.add(coin.amount);
        by_type
            .entry(coin.output_type)
            .or_default()
            .add(coin.amount);
        Ok::<_, Error>(())
    })?;
    println!("tip height: {height}");
    println!("exposed coins: {}", all.count);
    println!("exposed total: {}", all.total);
    for (output_type, tally) in by_type {
        println!("{output_type}: {} coins, {}", tally.count, tally.total);
    }
    Ok(())
}

fn dump(db: &db::Db) -> Result<(), Error> {
    let mut out = BufWriter::new(io::stdout().lock());
    db.for_each_exposed(|outpoint, coin| {
        writeln!(
            out,
            "{outpoint} {} {} {}",
            coin.amount.to_sat(),
            coin.output_type,
            coin.time
        )?;
        Ok::<_, Error>(())
    })?;
    out.flush()?;
    Ok(())
}
