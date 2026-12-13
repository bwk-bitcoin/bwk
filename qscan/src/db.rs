use std::{
    collections::HashMap,
    io,
    os::raw::c_int,
    path::Path,
    sync::{Once, OnceLock},
    time::Instant,
};

use bitcoin::{
    consensus::{deserialize, serialize},
    hashes::Hash,
    Amount, BlockHash, OutPoint,
};
use rusqlite::{ffi, params, Connection, OpenFlags, OptionalExtension, Transaction};

use crate::{
    cache::{Cache, Table},
    revealed::{self, RevealedFile},
    script::{OutputType, ScriptKey},
};

pub const EXPOSED: &str = "exposed";
pub const HIDDEN: &str = "hidden";
// Index of `hidden` by script: key is script key then outpoint, value is empty.
pub const BY_SCRIPT: &str = "by_script";
pub const REVEALED: &str = "revealed";
pub const META: &str = "meta";
const TABLES: [&str; 5] = [EXPOSED, HIDDEN, BY_SCRIPT, REVEALED, META];

const TIP_KEY: &[u8] = b"tip";
// Negative means KiB for SQLite: a 1 GiB page cache per connection.
const CACHE_SIZE: i64 = -1024 * 1024;
// The page cache of each fetch worker's read connection, 16 MiB: with mmap,
// reads come from the OS page cache.
const READER_CACHE_SIZE: i64 = -16 * 1024;
// Above any db size: SQLite lowers it to its compiled maximum, which
// .cargo/config.toml raises.
const MMAP_SIZE: i64 = 1 << 40;
const MIB: usize = 1024 * 1024;
// Rows per transaction of a bulk load.
const LOAD_BATCH: usize = 1_000_000;

const HEIGHT_SIZE: usize = 4;
const OUTPOINT_SIZE: usize = 36;
const SCRIPT_KEY_SIZE: usize = 20;
const AMOUNT_SIZE: usize = 8;
const TIME_SIZE: usize = 4;

/// An outpoint as stored: txid then vout, little endian.
pub type OutpointKey = [u8; OUTPOINT_SIZE];
/// A `by_script` key: script key then outpoint.
pub type ByScriptKey = [u8; SCRIPT_KEY_SIZE + OUTPOINT_SIZE];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("corrupt entry in {0}")]
    Corrupt(&'static str),
    #[error("revealed key file: {0}")]
    RevealedFile(#[from] io::Error),
}

/// An unspent output: amount, output type and the time of its block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coin {
    pub amount: Amount,
    pub output_type: OutputType,
    pub time: u32,
}

impl Coin {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = self.amount.to_sat().to_le_bytes().to_vec();
        bytes.push(self.output_type as u8);
        bytes.extend_from_slice(&self.time.to_le_bytes());
        bytes
    }

    fn decode(table: &'static str, bytes: &[u8]) -> Result<Self, Error> {
        let (amount, rest) = bytes
            .split_first_chunk::<AMOUNT_SIZE>()
            .ok_or(Error::Corrupt(table))?;
        let (output_type, time) = rest.split_first().ok_or(Error::Corrupt(table))?;
        let time: [u8; TIME_SIZE] = time.try_into().map_err(|_| Error::Corrupt(table))?;
        Ok(Self {
            amount: Amount::from_sat(u64::from_le_bytes(*amount)),
            output_type: OutputType::from_u8(*output_type).ok_or(Error::Corrupt(table))?,
            time: u32::from_le_bytes(time),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tip {
    pub height: u32,
    pub hash: BlockHash,
}

impl Tip {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = self.height.to_le_bytes().to_vec();
        bytes.extend_from_slice(self.hash.as_byte_array());
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (height, hash) = bytes
            .split_first_chunk::<HEIGHT_SIZE>()
            .ok_or(Error::Corrupt(META))?;
        let hash = BlockHash::from_slice(hash).map_err(|_| Error::Corrupt(META))?;
        Ok(Self {
            height: u32::from_le_bytes(*height),
            hash,
        })
    }
}

/// Rows a write touched, per table.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    pub exposed: usize,
    pub hidden: usize,
    pub by_script: usize,
    pub revealed: usize,
}

/// Disk rows read ahead of apply, keyed as the reads are. A missing key was
/// not read; a `None` or `false` value was read and found absent.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Prefetch {
    pub exposed: HashMap<OutpointKey, Option<Coin>>,
    pub hidden: HashMap<OutpointKey, Option<(ScriptKey, Coin)>>,
    pub revealed: HashMap<ScriptKey, bool>,
    pub by_script: HashMap<ScriptKey, Vec<ByScriptKey>>,
}

/// One connection to the scan state. Every unspent spendable output is in
/// exactly one of `exposed` and `hidden`; `revealed` holds the script keys a
/// spend showed.
pub struct Db {
    conn: Connection,
    /// The keys revealed up to the bootstrap, when the db was bootstrapped.
    /// `revealed` then only holds the ones revealed after.
    bootstrap_revealed: Option<RevealedFile>,
}

/// The return code of turning SQLite's memory statistics off.
static MEMSTATUS: OnceLock<c_int> = OnceLock::new();
static MMAP_LOGGED: Once = Once::new();

/// Turns SQLite's memory statistics off, before the first connection opens.
/// With them on, every SQLite allocation takes one process-wide mutex, which
/// the fetch workers' readers contend on.
pub fn configure_sqlite() -> c_int {
    *MEMSTATUS.get_or_init(|| {
        // SAFETY: every connection of this process opens through `Db`, which
        // calls this first, so SQLite is not initialized yet and no other
        // thread is inside SQLite.
        let rc = unsafe { ffi::sqlite3_config(ffi::SQLITE_CONFIG_MEMSTATUS, 0 as c_int) };
        log::debug!("sqlite3_config(SQLITE_CONFIG_MEMSTATUS, 0) returned {rc}");
        rc
    })
}

/// Maps the db file so reads come from the OS page cache without a read
/// call per page.
fn enable_mmap(conn: &Connection) -> Result<(), Error> {
    let size: i64 = conn.pragma_update_and_check(None, "mmap_size", MMAP_SIZE, |row| row.get(0))?;
    MMAP_LOGGED.call_once(|| log::info!("sqlite mmap_size {} MiB", size / MIB as i64));
    Ok(())
}

impl Db {
    pub fn open(path: &Path) -> Result<Self, Error> {
        configure_sqlite();
        let conn = Connection::open(path)?;
        let _: String =
            conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "cache_size", CACHE_SIZE)?;
        enable_mmap(&conn)?;
        for table in TABLES {
            conn.execute(
                &format!(
                    "CREATE TABLE IF NOT EXISTS {table} (key BLOB PRIMARY KEY, value BLOB) WITHOUT ROWID"
                ),
                [],
            )?;
        }
        Self::with_revealed_file(conn, path)
    }

    /// A connection that only reads, with a small page cache, for the fetch
    /// workers. The db must already exist.
    pub fn open_read_only(path: &Path) -> Result<Self, Error> {
        configure_sqlite();
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.pragma_update(None, "cache_size", READER_CACHE_SIZE)?;
        enable_mmap(&conn)?;
        Self::with_revealed_file(conn, path)
    }

    fn with_revealed_file(conn: Connection, path: &Path) -> Result<Self, Error> {
        Ok(Self {
            conn,
            bootstrap_revealed: RevealedFile::open(&revealed::path(path))?,
        })
    }

    pub fn tip(&self) -> Result<Option<Tip>, Error> {
        self.get(META, TIP_KEY)?
            .map(|bytes| Tip::decode(&bytes))
            .transpose()
    }

    /// Calls `f` on every exposed coin.
    pub fn for_each_exposed<E: From<Error>>(
        &self,
        mut f: impl FnMut(OutPoint, Coin) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT key, value FROM {EXPOSED}"))
            .map_err(Error::from)?;
        let mut rows = stmt.query([]).map_err(Error::from)?;
        while let Some(row) = rows.next().map_err(Error::from)? {
            let outpoint =
                decode_outpoint(EXPOSED, &row.get::<_, Vec<u8>>(0).map_err(Error::from)?)?;
            let coin = Coin::decode(EXPOSED, &row.get::<_, Vec<u8>>(1).map_err(Error::from)?)?;
            f(outpoint, coin)?;
        }
        Ok(())
    }

    pub fn exposed(&self, outpoint: &OutpointKey) -> Result<Option<Coin>, Error> {
        self.get(EXPOSED, outpoint)?
            .map(|value| Coin::decode(EXPOSED, &value))
            .transpose()
    }

    pub fn hidden(&self, outpoint: &OutpointKey) -> Result<Option<(ScriptKey, Coin)>, Error> {
        self.get(HIDDEN, outpoint)?
            .map(|value| decode_hidden(&value))
            .transpose()
    }

    pub fn is_revealed(&self, key: &ScriptKey) -> Result<bool, Error> {
        if let Some(file) = &self.bootstrap_revealed {
            if file.contains(key) {
                return Ok(true);
            }
        }
        Ok(self
            .conn
            .prepare_cached(&format!("SELECT 1 FROM {REVEALED} WHERE key = ?1"))?
            .exists([key])?)
    }

    /// The `by_script` rows of `key`.
    pub fn by_script(&self, key: &ScriptKey) -> Result<Vec<ByScriptKey>, Error> {
        let (first, last) = by_script_range(key);
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT key FROM {BY_SCRIPT} WHERE key BETWEEN ?1 AND ?2"
        ))?;
        let rows = stmt
            .query_map(params![first, last], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|row| ByScriptKey::try_from(row.as_slice()).map_err(|_| Error::Corrupt(BY_SCRIPT)))
            .collect()
    }

    /// Writes `cache` and its tip in one transaction, then truncates the WAL.
    pub fn write(&mut self, cache: &Cache) -> Result<Written, Error> {
        let start = Instant::now();
        let tx = self.conn.transaction()?;
        let written = Written {
            exposed: write_table(&tx, EXPOSED, &cache.exposed, Coin::encode)?,
            hidden: write_table(&tx, HIDDEN, &cache.hidden, |(key, coin)| {
                encode_hidden(key, coin)
            })?,
            by_script: write_table(&tx, BY_SCRIPT, &cache.by_script, |_| Vec::new())?,
            revealed: write_table(&tx, REVEALED, &cache.revealed, |_| Vec::new())?,
        };
        if let Some(tip) = &cache.tip {
            put(&tx, META, TIP_KEY, &tip.encode())?;
        }
        tx.commit()?;
        let committed = start.elapsed();
        let busy = checkpoint(&self.conn)?;
        log::info!(
            "wrote {} MB cache up to height {}: {written:?}, commit {committed:.1?}, checkpoint {:.1?}{}",
            cache.estimated_bytes() / MIB,
            cache.tip.map_or(0, |tip| tip.height),
            start.elapsed() - committed,
            if busy { " (wal busy)" } else { "" },
        );
        Ok(written)
    }

    /// Writes rows in bulk for a db built from scratch.
    pub fn loader(&mut self) -> Loader<'_> {
        Loader {
            conn: &self.conn,
            exposed: upsert_sql(EXPOSED),
            hidden: upsert_sql(HIDDEN),
            by_script: upsert_sql(BY_SCRIPT),
            pending: 0,
        }
    }

    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .conn
            .prepare_cached(&format!("SELECT value FROM {table} WHERE key = ?1"))?
            .query_row([key], |row| row.get(0))
            .optional()?)
    }
}

/// Inserts rows, committing every `LOAD_BATCH` of them. The tip goes in last,
/// so a db cut short has none.
pub struct Loader<'a> {
    conn: &'a Connection,
    exposed: String,
    hidden: String,
    by_script: String,
    pending: usize,
}

impl Loader<'_> {
    pub fn put_exposed(&mut self, outpoint: &OutpointKey, coin: &Coin) -> Result<(), Error> {
        let value = coin.encode();
        Self::insert(
            self.conn,
            &mut self.pending,
            &self.exposed,
            outpoint,
            &value,
        )
    }

    pub fn put_hidden(
        &mut self,
        outpoint: &OutpointKey,
        key: &ScriptKey,
        coin: &Coin,
    ) -> Result<(), Error> {
        let value = encode_hidden(key, coin);
        Self::insert(self.conn, &mut self.pending, &self.hidden, outpoint, &value)
    }

    pub fn put_by_script(&mut self, row: &ByScriptKey) -> Result<(), Error> {
        Self::insert(self.conn, &mut self.pending, &self.by_script, row, &[])
    }

    pub fn finish(mut self, tip: &Tip) -> Result<(), Error> {
        let sql = upsert_sql(META);
        Self::insert(self.conn, &mut self.pending, &sql, TIP_KEY, &tip.encode())?;
        self.conn.execute_batch("COMMIT")?;
        if checkpoint(self.conn)? {
            log::info!("wal busy after the load");
        }
        Ok(())
    }

    fn insert(
        conn: &Connection,
        pending: &mut usize,
        sql: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), Error> {
        if *pending == LOAD_BATCH {
            conn.execute_batch("COMMIT")?;
            *pending = 0;
        }
        if *pending == 0 {
            conn.execute_batch("BEGIN")?;
        }
        conn.prepare_cached(sql)?.execute(params![key, value])?;
        *pending += 1;
        Ok(())
    }
}

/// Returns true when readers kept the WAL busy, in which case a later write
/// resets it.
fn checkpoint(conn: &Connection) -> Result<bool, Error> {
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    Ok(busy != 0)
}

fn upsert_sql(table: &str) -> String {
    format!("INSERT OR REPLACE INTO {table} (key, value) VALUES (?1, ?2)")
}

fn write_table<K: AsRef<[u8]> + Ord, V>(
    tx: &Transaction,
    table: &str,
    rows: &Table<K, V>,
    encode: impl Fn(&V) -> Vec<u8>,
) -> Result<usize, Error> {
    let mut upsert = tx.prepare_cached(&upsert_sql(table))?;
    let mut delete = tx.prepare_cached(&format!("DELETE FROM {table} WHERE key = ?1"))?;
    for (key, value) in rows.iter() {
        match value {
            Some(value) => upsert.execute(params![key.as_ref(), encode(value)])?,
            None => delete.execute([key.as_ref()])?,
        };
    }
    Ok(rows.len())
}

fn put(tx: &Transaction, table: &str, key: &[u8], value: &[u8]) -> Result<(), Error> {
    tx.prepare_cached(&upsert_sql(table))?
        .execute(params![key, value])?;
    Ok(())
}

pub fn outpoint_key(outpoint: &OutPoint) -> OutpointKey {
    serialize(outpoint)
        .try_into()
        .expect("an outpoint serializes to 36 bytes")
}

pub fn decode_outpoint(table: &'static str, bytes: &[u8]) -> Result<OutPoint, Error> {
    deserialize(bytes).map_err(|_| Error::Corrupt(table))
}

pub fn by_script_key(key: &ScriptKey, outpoint: &OutpointKey) -> ByScriptKey {
    let mut bytes = [0u8; SCRIPT_KEY_SIZE + OUTPOINT_SIZE];
    let (script, rest) = bytes.split_at_mut(SCRIPT_KEY_SIZE);
    script.copy_from_slice(key);
    rest.copy_from_slice(outpoint);
    bytes
}

/// The first and last possible `by_script` keys of `key`.
pub fn by_script_range(key: &ScriptKey) -> (ByScriptKey, ByScriptKey) {
    (
        by_script_key(key, &[0x00; OUTPOINT_SIZE]),
        by_script_key(key, &[0xff; OUTPOINT_SIZE]),
    )
}

pub fn by_script_outpoint(key: &ByScriptKey) -> OutpointKey {
    let (_, outpoint) = key.split_at(SCRIPT_KEY_SIZE);
    outpoint
        .try_into()
        .expect("a by_script key ends with an outpoint")
}

fn encode_hidden(key: &ScriptKey, coin: &Coin) -> Vec<u8> {
    let mut value = key.to_vec();
    value.extend_from_slice(&coin.encode());
    value
}

fn decode_hidden(bytes: &[u8]) -> Result<(ScriptKey, Coin), Error> {
    let (key, coin) = bytes
        .split_first_chunk::<SCRIPT_KEY_SIZE>()
        .ok_or(Error::Corrupt(HIDDEN))?;
    Ok((*key, Coin::decode(HIDDEN, coin)?))
}

#[cfg(test)]
impl Db {
    /// Every row of every table, in key order.
    pub fn rows(&self) -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
        let mut rows = Vec::new();
        for table in TABLES {
            let mut stmt = self
                .conn
                .prepare(&format!("SELECT key, value FROM {table} ORDER BY key"))
                .unwrap();
            let table_rows = stmt
                .query_map([], |row| Ok((table, row.get(0)?, row.get(1)?)))
                .unwrap();
            rows.extend(table_rows.map(Result::unwrap));
        }
        rows
    }

    pub fn count(&self, table: &str) -> usize {
        self.conn
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::ffi;
    use temp_dir::TempDir;

    use crate::db::{configure_sqlite, Db, MMAP_SIZE};

    #[test]
    fn connections_are_tuned() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("qscan.db");
        let writer = Db::open(&path).unwrap();
        let reader = Db::open_read_only(&path).unwrap();
        assert_eq!(configure_sqlite(), ffi::SQLITE_OK);
        for db in [writer, reader] {
            let size: i64 = db
                .conn
                .query_row("PRAGMA mmap_size", [], |row| row.get(0))
                .unwrap();
            assert_eq!(size, MMAP_SIZE);
        }
    }
}
