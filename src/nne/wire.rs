//-----------------------------------------------------------------------------
// nne/wire.rs
//
// Shellden patch: the Advanced Networking Option (ANO) negotiation that
// precedes Oracle Net native network encryption. The client sends one
// message naming its four services (supervisor, authentication,
// encryption, data integrity); the server answers with the algorithms it
// picked and, when any is active, its Diffie-Hellman parameters; the
// client then sends its public key and the session continues encrypted.
//
// Every byte of the reply is the server's: lengths are checked against
// what is left, nothing indexes or panics.
//
// The message, service and item layout, the item kinds and the
// constants below are derived from go-ora (MIT; vendor/README.md), then
// checked against packet captures of Oracle AI Database 26ai Free.
//-----------------------------------------------------------------------------

use crate::error::Error;

const MAGIC: u32 = 0xDEAD_BEEF;
const VERSION: u32 = 0x1700_0000;
const HEADER_LEN: usize = 13;

pub(super) const AUTHENTICATION: u16 = 1;
pub(super) const ENCRYPTION: u16 = 2;
pub(super) const INTEGRITY: u16 = 3;
pub(super) const SUPERVISOR: u16 = 4;

// item kinds
const KIND_STRING: u16 = 0;
const KIND_BYTES: u16 = 1;
const KIND_UB1: u16 = 2;
const KIND_UB2: u16 = 3;
const KIND_VERSION: u16 = 5;
const KIND_STATUS: u16 = 6;

// the client id and service order the supervisor sends
const SUPERVISOR_CID: [u8; 8] = [0, 0, 16, 28, 102, 236, 40, 234];
const SUPERVISOR_ARRAY: u16 = 3;
const SUPERVISOR_OK: u16 = 31;

const AUTH_MARKER: u16 = 0xE0E1;
const AUTH_STATUS_CLIENT: u16 = 0xFCFF;
const AUTH_STATUS_ACTIVE: u16 = 0xFAFF;
const AUTH_STATUS_NONE: u16 = 0xFBFF;

/// The integrity service carries the Diffie-Hellman parameters when it
/// has this many items.
const INTEGRITY_ITEMS_WITH_DH: u16 = 8;

/// The largest Diffie-Hellman group read, in bits: it bounds the
/// modular exponentiation a server can ask for.
pub(super) const MAX_GROUP_BITS: u16 = 8192;

/// The server's Diffie-Hellman parameters, as sent.
pub(super) struct DhParams {
    pub(super) group_bits: u16,
    pub(super) generator: Vec<u8>,
    pub(super) prime: Vec<u8>,
    pub(super) server_public: Vec<u8>,
    pub(super) iv: Vec<u8>,
}

/// What the server picked.
pub(super) struct Reply {
    pub(super) encryption: u8,
    pub(super) encryption_version: u32,
    pub(super) integrity: u8,
    pub(super) integrity_version: u32,
    pub(super) dh: Option<DhParams>,
}

/// Appends one item: its length, its kind and its body.
fn put_item(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    let len = u16::try_from(body.len()).unwrap_or(u16::MAX);
    out.extend(len.to_be_bytes());
    out.extend(kind.to_be_bytes());
    out.extend(body);
}

/// A service: its id, how many items follow, no error, the items.
fn service(id: u16, items: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend((items.len() as u16).to_be_bytes());
    out.extend(0u32.to_be_bytes());
    for (kind, body) in items {
        put_item(&mut out, *kind, body);
    }
    out
}

/// The message header and its services.
fn message(services: &[Vec<u8>]) -> Vec<u8> {
    let len = HEADER_LEN + services.iter().map(Vec::len).sum::<usize>();
    let mut out = MAGIC.to_be_bytes().to_vec();
    out.extend(u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    out.extend(VERSION.to_be_bytes());
    out.extend((services.len() as u16).to_be_bytes());
    out.push(0);
    for s in services {
        out.extend(s);
    }
    out
}

/// The client's offer: no authentication adapter, and the encryption and
/// integrity algorithms by id, "none" first so a server that neither
/// requests nor requires them leaves the session as it is (Oracle's
/// client default, ACCEPTED).
pub(super) fn offer(encryption: &[u8], integrity: &[u8]) -> Vec<u8> {
    let version = || (KIND_VERSION, VERSION.to_be_bytes().to_vec());
    let mut array = MAGIC.to_be_bytes().to_vec();
    array.extend(SUPERVISOR_ARRAY.to_be_bytes());
    let order = [SUPERVISOR, AUTHENTICATION, ENCRYPTION, INTEGRITY];
    array.extend((order.len() as u32).to_be_bytes());
    for id in order {
        array.extend(id.to_be_bytes());
    }
    let with_none = |algorithms: &[u8]| {
        let mut ids = vec![0u8];
        ids.extend(algorithms);
        ids
    };
    message(&[
        service(
            SUPERVISOR,
            &[
                version(),
                (KIND_BYTES, SUPERVISOR_CID.to_vec()),
                (KIND_BYTES, array),
            ],
        ),
        service(
            AUTHENTICATION,
            &[
                version(),
                (KIND_UB2, AUTH_MARKER.to_be_bytes().to_vec()),
                (KIND_STATUS, AUTH_STATUS_CLIENT.to_be_bytes().to_vec()),
            ],
        ),
        service(
            ENCRYPTION,
            &[
                version(),
                (KIND_BYTES, with_none(encryption)),
                (KIND_UB1, vec![1]),
            ],
        ),
        service(INTEGRITY, &[version(), (KIND_BYTES, with_none(integrity))]),
    ])
}

/// The client's Diffie-Hellman public key, under the integrity service.
pub(super) fn public_key(key: &[u8]) -> Vec<u8> {
    message(&[service(INTEGRITY, &[(KIND_BYTES, key.to_vec())])])
}

/// A cursor over the server's bytes.
struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.buf.len() {
            return Err(Error::nne_failed(
                "the negotiation reply is cut short",
            ));
        }
        let (head, rest) = self.buf.split_at(n);
        self.buf = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_be_bytes)
    }

    /// An item of `kind`; a different kind is a reply out of step.
    fn item(&mut self, kind: u16) -> Result<&'a [u8], Error> {
        let len = usize::from(self.u16()?);
        if self.u16()? != kind {
            return Err(Error::nne_failed(
                "the negotiation reply is out of step",
            ));
        }
        self.take(len)
    }

    /// A fixed-size item of `kind`.
    fn fixed<const N: usize>(&mut self, kind: u16) -> Result<[u8; N], Error> {
        let body = self.item(kind)?;
        body.try_into().map_err(|_| {
            Error::nne_failed("a negotiation value has the wrong size")
        })
    }

    fn version(&mut self) -> Result<u32, Error> {
        self.fixed(KIND_VERSION).map(u32::from_be_bytes)
    }

    fn status(&mut self) -> Result<u16, Error> {
        self.fixed(KIND_STATUS).map(u16::from_be_bytes)
    }

    fn ub1(&mut self) -> Result<u8, Error> {
        self.fixed::<1>(KIND_UB1).map(|[b]| b)
    }

    fn ub2(&mut self) -> Result<u16, Error> {
        self.fixed(KIND_UB2).map(u16::from_be_bytes)
    }

    fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        self.item(KIND_BYTES).map(<[u8]>::to_vec)
    }
}

/// An Oracle error the server put in a service, as an error the caller
/// can tell apart: ORA-12649 (unknown algorithm, as 23ai answers) and
/// ORA-12650 (no common algorithm) mean the server wants only what the
/// client refuses, since every strong algorithm was offered.
fn server_error(number: u32) -> Error {
    if number == 12649 || number == 12650 {
        Error::nne_weak(format!("ORA-{number}"))
    } else {
        Error::nne_failed(format!("ORA-{number}"))
    }
}

/// The total length the reply's header announces once `buf` holds the
/// header, `None` before.
pub(super) fn announced_len(buf: &[u8]) -> Result<Option<usize>, Error> {
    let mut r = Reader { buf };
    if buf.len() < 6 {
        return Ok(None);
    }
    if r.u32()? != MAGIC {
        return Err(Error::nne_failed("the negotiation reply has no header"));
    }
    Ok(Some(usize::from(r.u16()?)))
}

/// Reads the supervisor's answer: its status and service list.
fn read_supervisor(r: &mut Reader) -> Result<(), Error> {
    r.version()?;
    if r.status()? != SUPERVISOR_OK {
        return Err(Error::nne_failed("the supervisor service refused"));
    }
    let mut list = Reader { buf: r.item(KIND_BYTES)? };
    if list.u32()? != MAGIC || list.u16()? != SUPERVISOR_ARRAY {
        return Err(Error::nne_failed(
            "the supervisor's service list is malformed",
        ));
    }
    let count = usize::try_from(list.u32()?).unwrap_or(usize::MAX);
    list.take(count.saturating_mul(2))?;
    Ok(())
}

/// Reads the authentication answer; an adapter turned on (Kerberos, NTS,
/// RADIUS) is refused: none was offered.
fn read_authentication(r: &mut Reader, items: u16) -> Result<(), Error> {
    r.version()?;
    match r.status()? {
        AUTH_STATUS_NONE => Ok(()),
        AUTH_STATUS_ACTIVE if items > 2 => {
            r.ub1()?;
            r.item(KIND_STRING)?;
            Err(Error::nne_failed(
                "the server asks for an authentication adapter",
            ))
        }
        _ => Err(Error::nne_failed("the authentication service is malformed")),
    }
}

/// Reads the integrity answer and, with it, the Diffie-Hellman
/// parameters.
fn read_integrity(
    r: &mut Reader,
    items: u16,
) -> Result<(u32, u8, Option<DhParams>), Error> {
    let version = r.version()?;
    let algorithm = r.ub1()?;
    if items != INTEGRITY_ITEMS_WITH_DH {
        return Ok((version, algorithm, None));
    }
    let group_bits = r.ub2()?;
    let _prime_bits = r.ub2()?;
    let dh = DhParams {
        group_bits,
        generator: r.bytes()?,
        prime: r.bytes()?,
        server_public: r.bytes()?,
        iv: r.bytes()?,
    };
    if group_bits == 0 || group_bits > MAX_GROUP_BITS {
        return Err(Error::nne_failed(
            "the Diffie-Hellman group size is out of range",
        ));
    }
    Ok((version, algorithm, Some(dh)))
}

/// Parses the server's whole reply.
pub(super) fn read_reply(buf: &[u8]) -> Result<Reply, Error> {
    let mut r = Reader { buf };
    if r.u32()? != MAGIC {
        return Err(Error::nne_failed("the negotiation reply has no header"));
    }
    r.u16()?; // length, checked by the caller
    r.u32()?; // the server's version
    let count = r.u16()?;
    // a flag: the service that failed carries the Oracle error number
    let failed = r.take(1)?.first().is_some_and(|&flag| flag != 0);
    let mut reply = Reply {
        encryption: 0,
        encryption_version: 0,
        integrity: 0,
        integrity_version: 0,
        dh: None,
    };
    let mut seen = [false; 5];
    for _ in 0..count {
        let id = r.u16()?;
        let items = r.u16()?;
        let error = r.u32()?;
        if error != 0 {
            return Err(server_error(error));
        }
        match seen.get_mut(usize::from(id)) {
            Some(s) if id != 0 && !*s => *s = true,
            _ => {
                return Err(Error::nne_failed(
                    "the reply names an unknown service",
                ));
            }
        }
        match id {
            SUPERVISOR => read_supervisor(&mut r)?,
            AUTHENTICATION => read_authentication(&mut r, items)?,
            ENCRYPTION => {
                reply.encryption_version = r.version()?;
                reply.encryption = r.ub1()?;
            }
            _ => {
                let (version, algorithm, dh) = read_integrity(&mut r, items)?;
                reply.integrity_version = version;
                reply.integrity = algorithm;
                reply.dh = dh;
            }
        }
    }
    if failed {
        return Err(Error::nne_failed("the server refused the negotiation"));
    }
    Ok(reply)
}
