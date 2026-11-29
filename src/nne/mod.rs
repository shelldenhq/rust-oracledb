//-----------------------------------------------------------------------------
// nne/mod.rs
//
// Shellden patch: Oracle Net native network encryption (NNE) and data
// integrity for plain TCP connections, as an Oracle client does by default
// (SQLNET.ENCRYPTION_CLIENT = ACCEPTED): on when the server requests or
// requires it. Only AES (256, 192, 128) and SHA-2 / SHA-1 checksums are
// offered; DES, 3DES, RC4 and MD5 never are, so a server that insists on
// one of them fails the connect (NativeNetworkEncryptionWeak). Over TCPS
// the negotiation is skipped, as Oracle does.
//
// After the negotiation every DATA packet's payload (after its data flags)
// travels as: payload, checksum (when integrity is on), all AES-CBC
// encrypted (when encryption is on), then one byte saying whether the
// session key has been folded with the login's key yet.
//
// The algorithm ids, that packet layout, the IV taken from the shared
// secret's bytes 32..64, the key layout chosen by service version and
// the login-key folding are derived from go-ora (MIT; vendor/README.md).
//-----------------------------------------------------------------------------

mod keys;
mod wire;

use crate::error::Error;
use keys::{BLOCK, Checksum, Hash, PacketCipher};

/// Encryption algorithms offered, strongest first: AES256, AES192, AES128.
const OFFERED_ENCRYPTION: [u8; 3] = [17, 16, 15];
/// Integrity algorithms offered, strongest first: SHA512, SHA384, SHA256,
/// SHA1.
const OFFERED_INTEGRITY: [u8; 4] = [4, 6, 5, 3];
/// Encryption ids this driver refuses: RC4 (40, 56, 128, 256), DES40,
/// DES56, 3DES112, 3DES168.
const WEAK_ENCRYPTION: [u8; 8] = [1, 8, 10, 6, 3, 2, 11, 12];
/// Integrity ids this driver refuses: MD5.
const WEAK_INTEGRITY: [u8; 1] = [1];

/// The most bytes a reply may take before it is called malformed.
pub(crate) const MAX_REPLY: usize = 65536;

/// The algorithms a session negotiated, by Oracle's names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeEncryption {
    /// `AES256`, `AES192` or `AES128`; none when only integrity is on.
    pub encryption: Option<&'static str>,
    /// `SHA512`, `SHA384`, `SHA256` or `SHA1`; none when only encryption
    /// is on.
    pub integrity: Option<&'static str>,
}

fn encryption_name(id: u8) -> Option<&'static str> {
    match id {
        17 => Some("AES256"),
        16 => Some("AES192"),
        15 => Some("AES128"),
        _ => None,
    }
}

fn integrity_hash(id: u8) -> Option<(Hash, &'static str)> {
    match id {
        4 => Some((Hash::Sha512, "SHA512")),
        6 => Some((Hash::Sha384, "SHA384")),
        5 => Some((Hash::Sha256, "SHA256")),
        3 => Some((Hash::Sha1, "SHA1")),
        _ => None,
    }
}

/// Whether a service version uses the current key layout (Oracle 23 and
/// later, or an update that says so): the IV from the shared secret and
/// 15 key bytes in the checksum generators, instead of the server's IV
/// and 5 bytes.
fn current_layout(version: u32) -> bool {
    version >> 24 >= 23 || (version >> 12) & 0xFF == 1
}

/// The client's opening message.
pub(crate) fn offer() -> Vec<u8> {
    wire::offer(&OFFERED_ENCRYPTION, &OFFERED_INTEGRITY)
}

/// Whether `buf` holds the whole reply (its header announces the length).
pub(crate) fn reply_complete(buf: &[u8]) -> Result<bool, Error> {
    if buf.len() > MAX_REPLY {
        return Err(Error::nne_failed("the negotiation reply is too long"));
    }
    Ok(wire::announced_len(buf)?.is_some_and(|len| buf.len() >= len))
}

/// What the negotiation settled, kept so the keys can be folded after
/// the login.
struct Keys {
    encryption: u8,
    integrity: u8,
    encryption_layout: bool,
    integrity_layout: bool,
    session_key: Vec<u8>,
    iv: [u8; 32],
    server_iv: Vec<u8>,
}

/// An active session: the cipher and checksum of every DATA packet.
pub(crate) struct Nne {
    keys: Keys,
    cipher: Option<PacketCipher>,
    checksum: Option<Checksum>,
    folded: bool,
}

/// The negotiation's outcome: the session (none when the server turned
/// nothing on) and the public key message to send (when it gave
/// Diffie-Hellman parameters).
pub(crate) struct Outcome {
    pub(crate) session: Option<Nne>,
    pub(crate) public_key: Option<Vec<u8>>,
}

/// Reads the server's reply and derives the session.
pub(crate) fn settle(reply: &[u8]) -> Result<Outcome, Error> {
    let reply = wire::read_reply(reply)?;
    check_choice(
        reply.encryption,
        &OFFERED_ENCRYPTION,
        &WEAK_ENCRYPTION,
        "encryption",
    )?;
    check_choice(
        reply.integrity,
        &OFFERED_INTEGRITY,
        &WEAK_INTEGRITY,
        "integrity",
    )?;
    let Some(dh) = reply.dh else {
        if reply.encryption != 0 || reply.integrity != 0 {
            return Err(Error::nne_failed("the server sent no key exchange"));
        }
        return Ok(Outcome { session: None, public_key: None });
    };
    let len = usize::from(dh.group_bits).div_ceil(8);
    if dh.prime.len() != len
        || dh.server_public.len() != len
        || dh.generator.len() > len
    {
        return Err(Error::nne_failed(
            "the Diffie-Hellman values are out of step",
        ));
    }
    if len < 32 {
        return Err(Error::nne_failed(
            "the Diffie-Hellman group is too small",
        ));
    }
    let (public, shared) = keys::diffie_hellman(
        &dh.generator,
        &dh.prime,
        &dh.server_public,
        len,
    )?;
    let session = if reply.encryption == 0 && reply.integrity == 0 {
        None
    } else {
        Some(from_keys(
            (reply.encryption, reply.integrity),
            (
                current_layout(reply.encryption_version),
                current_layout(reply.integrity_version),
            ),
            shared,
            dh.iv,
        )?)
    };
    Ok(Outcome { session, public_key: Some(wire::public_key(&public)) })
}

/// A session from the chosen algorithms (encryption, integrity), their
/// key layouts, the Diffie-Hellman shared secret and the server's IV.
/// The current layout's IV is the 32 bytes after the secret's first 32.
pub(crate) fn from_keys(
    (encryption, integrity): (u8, u8),
    (encryption_layout, integrity_layout): (bool, bool),
    shared: Vec<u8>,
    server_iv: Vec<u8>,
) -> Result<Nne, Error> {
    let mut iv = [0u8; 32];
    for (slot, byte) in iv.iter_mut().zip(shared.iter().skip(32)) {
        *slot = *byte;
    }
    Nne::start(Keys {
        encryption,
        integrity,
        encryption_layout,
        integrity_layout,
        session_key: shared,
        iv,
        server_iv,
    })
}

/// An algorithm the server chose: none, one offered, or an error that
/// says whether it was a refused weak one.
fn check_choice(
    id: u8,
    offered: &[u8],
    weak: &[u8],
    what: &str,
) -> Result<(), Error> {
    if id == 0 || offered.contains(&id) {
        Ok(())
    } else if weak.contains(&id) {
        Err(Error::nne_weak(format!("{what} algorithm {id}")))
    } else {
        Err(Error::nne_failed(format!(
            "{what} algorithm {id} was not offered"
        )))
    }
}

/// The first block of an IV; a shorter one is an error.
fn first_block(iv: &[u8]) -> Result<[u8; BLOCK], Error> {
    iv.get(..BLOCK)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::nne_failed("the negotiated IV is too short"))
}

impl Nne {
    fn start(keys: Keys) -> Result<Nne, Error> {
        let mut nne =
            Nne { keys, cipher: None, checksum: None, folded: false };
        nne.activate()?;
        Ok(nne)
    }

    /// Builds the cipher and checksum from the current keys.
    fn activate(&mut self) -> Result<(), Error> {
        let k = &self.keys;
        self.cipher = match encryption_name(k.encryption) {
            Some(_) => {
                let len = match k.encryption {
                    17 => 32,
                    16 => 24,
                    _ => 16,
                };
                let key = k.session_key.get(..len).ok_or_else(|| {
                    Error::nne_failed(
                        "the negotiated session key is too short",
                    )
                })?;
                let iv = if k.encryption_layout {
                    first_block(&k.iv)?
                } else if k.server_iv.is_empty() {
                    [0; BLOCK]
                } else {
                    first_block(&k.server_iv)?
                };
                Some(PacketCipher::new(key, iv)?)
            }
            None => None,
        };
        self.checksum = match integrity_hash(k.integrity) {
            Some((hash, _)) => {
                let (iv, prefix) = if k.integrity_layout {
                    (&k.iv[..], 15)
                } else {
                    (k.server_iv.as_slice(), 5)
                };
                Some(Checksum::new(
                    hash,
                    &k.session_key,
                    iv,
                    prefix,
                    k.integrity_layout,
                )?)
            }
            None => None,
        };
        Ok(())
    }

    /// The negotiated algorithms.
    pub(crate) fn algorithms(&self) -> NativeEncryption {
        NativeEncryption {
            encryption: encryption_name(self.keys.encryption),
            integrity: integrity_hash(self.keys.integrity)
                .map(|(_, name)| name),
        }
    }

    /// The most bytes `seal` adds to a payload.
    pub(crate) fn overhead(&self) -> usize {
        self.checksum.as_ref().map_or(0, Checksum::len)
            + if self.cipher.is_some() { BLOCK + 1 } else { 0 }
            + 1
    }

    /// Folds the login's key into the session key (and, with the current
    /// layout, the IV) once the login has succeeded, as the server does,
    /// and starts the cipher and checksum again from the new keys.
    pub(crate) fn fold(&mut self, login_key: &[u8]) -> Result<(), Error> {
        for (k, l) in self.keys.session_key.iter_mut().zip(login_key) {
            *k ^= l;
        }
        if self.keys.encryption_layout || self.keys.integrity_layout {
            for (v, l) in self.keys.iv.iter_mut().zip(login_key) {
                *v ^= l;
            }
        }
        self.activate()?;
        self.folded = true;
        Ok(())
    }

    /// Draws fresh checksum keys after a reset marker.
    pub(crate) fn restart(&mut self) -> Result<(), Error> {
        match self.checksum.as_mut() {
            Some(c) => c.restart(),
            None => Ok(()),
        }
    }

    /// An outgoing payload as it travels.
    pub(crate) fn seal(&mut self, payload: &[u8]) -> Vec<u8> {
        let mut out = payload.to_vec();
        if let Some(c) = self.checksum.as_mut() {
            out.extend(c.outgoing(payload));
        }
        if let Some(c) = self.cipher.as_ref() {
            out = c.seal(&out);
        }
        out.push(u8::from(self.folded));
        out
    }

    /// An incoming payload as sent: decrypted and its checksum checked.
    pub(crate) fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let (_, body) = sealed.split_last().ok_or_else(|| {
            Error::nne_failed("an encrypted packet is empty")
        })?;
        let plain = match self.cipher.as_ref() {
            Some(c) => c.open(body)?,
            None => body.to_vec(),
        };
        let Some(checksum) = self.checksum.as_mut() else {
            return Ok(plain);
        };
        let at = plain.len().checked_sub(checksum.len()).ok_or_else(|| {
            Error::nne_failed("a packet is shorter than its checksum")
        })?;
        let (data, sum) = plain.split_at(at);
        if !checksum.incoming(data, sum) {
            return Err(Error::nne_failed(
                "a packet failed its integrity check",
            ));
        }
        Ok(data.to_vec())
    }
}
