//-----------------------------------------------------------------------------
// nne/keys.rs
//
// Shellden patch: the cryptography of Oracle Net native network
// encryption — the Diffie-Hellman exchange, AES-CBC packet encryption and
// the keyed checksums of the data integrity service. The checksum keys
// come from keystreams (AES-CBC over a running block for SHA-2, RC4 for
// SHA-1; RC4 here only derives SHA-1's checksum keys, it never encrypts
// data). The packet cipher's padding byte and the checksum key schedules
// (generator, the 0xFF, 90 and 180 tags, the carried-over SHA-2 seed and
// masks) are derived from go-ora (MIT; vendor/README.md).
//-----------------------------------------------------------------------------

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use num_bigint::BigUint;
use rand::RngExt;
use sha2::Digest;

use crate::error::Error;

pub(super) const BLOCK: usize = 16;

/// The key byte that turns the checksum seed into the sending key.
const SEND_TAG: u8 = 90;
/// The key byte that turns the checksum seed into the receiving key.
const RECEIVE_TAG: u8 = 180;
/// The byte after the session key's prefix in a checksum generator key.
const GENERATOR_TAG: u8 = 0xFF;

/// AES with any of its three key sizes.
pub(super) enum Aes {
    A128(Box<aes::Aes128>),
    A192(Box<aes::Aes192>),
    A256(Box<aes::Aes256>),
}

impl Aes {
    pub(super) fn new(key: &[u8]) -> Result<Aes, Error> {
        let bad = |_| Error::nne_failed("an AES key has the wrong size");
        Ok(match key.len() {
            16 => Aes::A128(Box::new(
                aes::Aes128::new_from_slice(key).map_err(bad)?,
            )),
            24 => Aes::A192(Box::new(
                aes::Aes192::new_from_slice(key).map_err(bad)?,
            )),
            32 => Aes::A256(Box::new(
                aes::Aes256::new_from_slice(key).map_err(bad)?,
            )),
            _ => {
                return Err(Error::nne_failed(
                    "an AES key has the wrong size",
                ));
            }
        })
    }

    fn encrypt(&self, block: &mut [u8; BLOCK]) {
        let mut b = aes::Block::from(*block);
        match self {
            Aes::A128(c) => c.encrypt_block(&mut b),
            Aes::A192(c) => c.encrypt_block(&mut b),
            Aes::A256(c) => c.encrypt_block(&mut b),
        }
        block.copy_from_slice(&b);
    }

    fn decrypt(&self, block: &mut [u8; BLOCK]) {
        let mut b = aes::Block::from(*block);
        match self {
            Aes::A128(c) => c.decrypt_block(&mut b),
            Aes::A192(c) => c.decrypt_block(&mut b),
            Aes::A256(c) => c.decrypt_block(&mut b),
        }
        block.copy_from_slice(&b);
    }
}

fn xor_into(target: &mut [u8; BLOCK], other: &[u8; BLOCK]) {
    for (t, o) in target.iter_mut().zip(other) {
        *t ^= o;
    }
}

/// AES-CBC whose chain carries over from one call to the next: the
/// keystream of the SHA-2 checksums.
pub(super) struct ChainedCbc {
    aes: Aes,
    chain: [u8; BLOCK],
}

impl ChainedCbc {
    pub(super) fn new(
        key: &[u8],
        iv: [u8; BLOCK],
    ) -> Result<ChainedCbc, Error> {
        Ok(ChainedCbc { aes: Aes::new(key)?, chain: iv })
    }

    /// Encrypts `data` (whole blocks) in place, continuing the chain.
    pub(super) fn encrypt(&mut self, data: &mut [u8]) {
        for block in data.as_chunks_mut::<BLOCK>().0 {
            xor_into(block, &self.chain);
            self.aes.encrypt(block);
            self.chain = *block;
        }
    }
}

/// Packet encryption: AES-CBC from the same IV for every packet, the
/// plaintext zero-padded to whole blocks and one byte after the cipher
/// text saying how much padding was added, plus one.
pub(super) struct PacketCipher {
    aes: Aes,
    iv: [u8; BLOCK],
}

impl PacketCipher {
    pub(super) fn new(
        key: &[u8],
        iv: [u8; BLOCK],
    ) -> Result<PacketCipher, Error> {
        Ok(PacketCipher { aes: Aes::new(key)?, iv })
    }

    pub(super) fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let pad = (BLOCK - plain.len() % BLOCK) % BLOCK;
        let mut out = Vec::with_capacity(plain.len() + pad + 1);
        out.extend_from_slice(plain);
        out.resize(plain.len() + pad, 0);
        let mut chain = self.iv;
        for block in out.as_chunks_mut::<BLOCK>().0 {
            xor_into(block, &chain);
            self.aes.encrypt(block);
            chain = *block;
        }
        out.push(pad as u8 + 1);
        out
    }

    pub(super) fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let bad = || Error::nne_failed("an encrypted packet is malformed");
        let (&pad_byte, cipher_text) = sealed.split_last().ok_or_else(bad)?;
        let pad = usize::from(pad_byte).checked_sub(1).ok_or_else(bad)?;
        if cipher_text.len() % BLOCK != 0
            || pad >= BLOCK
            || pad > cipher_text.len()
        {
            return Err(bad());
        }
        let mut out = cipher_text.to_vec();
        let mut chain = self.iv;
        for block in out.as_chunks_mut::<BLOCK>().0 {
            let next = *block;
            self.aes.decrypt(block);
            xor_into(block, &chain);
            chain = next;
        }
        out.truncate(cipher_text.len() - pad);
        Ok(out)
    }
}

/// RC4's keystream (only ever XORed over zeros: a key generator).
pub(super) struct Rc4 {
    state: Box<[u8; 256]>,
    i: u8,
    j: u8,
}

impl Rc4 {
    pub(super) fn new(key: &[u8]) -> Result<Rc4, Error> {
        if key.is_empty() || key.len() > 256 {
            return Err(Error::nne_failed(
                "a checksum key has the wrong size",
            ));
        }
        let mut state = Box::new([0u8; 256]);
        for (n, s) in state.iter_mut().enumerate() {
            *s = n as u8;
        }
        let mut j: u8 = 0;
        for n in 0..256 {
            let k = key.get(n % key.len()).copied().unwrap_or(0);
            j = j
                .wrapping_add(state.get(n).copied().unwrap_or(0))
                .wrapping_add(k);
            state.swap(n, usize::from(j));
        }
        Ok(Rc4 { state, i: 0, j: 0 })
    }

    pub(super) fn keystream(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            self.i = self.i.wrapping_add(1);
            let si = self.state.get(usize::from(self.i)).copied().unwrap_or(0);
            self.j = self.j.wrapping_add(si);
            self.state.swap(usize::from(self.i), usize::from(self.j));
            let sum = si.wrapping_add(
                self.state.get(usize::from(self.i)).copied().unwrap_or(0),
            );
            out.push(self.state.get(usize::from(sum)).copied().unwrap_or(0));
        }
        out
    }
}

/// A digest of the data integrity service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub(super) fn len(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    /// The digest of `parts` in order.
    pub(super) fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut d = D::new();
            for p in parts {
                d.update(p);
            }
            d.finalize().to_vec()
        }
        match self {
            Hash::Sha1 => run::<sha1::Sha1>(parts),
            Hash::Sha256 => run::<sha2::Sha256>(parts),
            Hash::Sha384 => run::<sha2::Sha384>(parts),
            Hash::Sha512 => run::<sha2::Sha512>(parts),
        }
    }
}

/// Equal in time that does not depend on where they differ.
pub(super) fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The client's half of the Diffie-Hellman exchange: its public key and
/// the shared secret, both `len` bytes, big-endian.
pub(super) fn diffie_hellman(
    generator: &[u8],
    prime: &[u8],
    server_public: &[u8],
    len: usize,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let p = BigUint::from_bytes_be(prime);
    let g = BigUint::from_bytes_be(generator);
    let y = BigUint::from_bytes_be(server_public);
    let one = BigUint::from(1u8);
    let two = BigUint::from(2u8);
    let p_minus_one = if p > two { &p - &one } else { one.clone() };
    if p <= two || g < two || g >= p_minus_one || y < two || y >= p_minus_one {
        return Err(Error::nne_failed(
            "the Diffie-Hellman parameters are unsafe",
        ));
    }
    let mut secret = vec![0u8; len];
    rand::rng().fill(&mut secret[..]);
    let x = BigUint::from_bytes_be(&secret);
    let public = fixed_width(&g.modpow(&x, &p), len)?;
    let shared = fixed_width(&y.modpow(&x, &p), len)?;
    Ok((public, shared))
}

/// `n` as exactly `len` big-endian bytes.
fn fixed_width(n: &BigUint, len: usize) -> Result<Vec<u8>, Error> {
    let raw = n.to_bytes_be();
    let lead = len.checked_sub(raw.len()).ok_or_else(|| {
        Error::nne_failed("a Diffie-Hellman value is too long")
    })?;
    let mut out = vec![0u8; lead];
    out.extend(raw);
    Ok(out)
}

/// A keyed checksum stream: each packet's checksum hashes the data with
/// the next mask of a per-direction keystream.
pub(super) enum Checksum {
    /// SHA-2: AES-128-CBC keystreams.
    Sha2 {
        hash: Hash,
        prefix: usize,
        seed: [u8; 32],
        generator: ChainedCbc,
        send: ChainedCbc,
        receive: ChainedCbc,
        send_mask: Vec<u8>,
        receive_mask: Vec<u8>,
    },
    /// SHA-1: RC4 keystreams.
    Sha1 { prefix: usize, generator: Rc4, send: Rc4, receive: Rc4 },
}

impl Checksum {
    /// The checksum for `hash` from the session key and IV, `prefix`
    /// bytes of the key in its generator (15 for current servers, 5 for
    /// old ones).
    pub(super) fn new(
        hash: Hash,
        key: &[u8],
        iv: &[u8],
        prefix: usize,
        new_key_layout: bool,
    ) -> Result<Checksum, Error> {
        let short =
            || Error::nne_failed("the negotiated session key is too short");
        if hash == Hash::Sha1 {
            let part = if new_key_layout {
                key.get(..prefix)
            } else {
                key.len().checked_sub(prefix).and_then(|at| key.get(at..))
            }
            .ok_or_else(short)?;
            let mut seed = part.to_vec();
            seed.push(GENERATOR_TAG);
            seed.extend_from_slice(iv);
            let mut sum = Checksum::Sha1 {
                prefix,
                generator: Rc4::new(&seed)?,
                send: Rc4::new(&[0])?,
                receive: Rc4::new(&[0])?,
            };
            sum.restart()?;
            return Ok(sum);
        }
        let mut aes_key = [0u8; BLOCK];
        let part = key.get(..prefix).ok_or_else(short)?;
        aes_key.get_mut(..prefix).ok_or_else(short)?.copy_from_slice(part);
        *aes_key.get_mut(prefix).ok_or_else(short)? = GENERATOR_TAG;
        let start: [u8; BLOCK] =
            iv.get(..BLOCK).and_then(|v| v.try_into().ok()).ok_or_else(
                || Error::nne_failed("the negotiated IV is too short"),
            )?;
        let mut sum = Checksum::Sha2 {
            hash,
            prefix,
            seed: [0u8; 32],
            generator: ChainedCbc::new(&aes_key, start)?,
            send: ChainedCbc::new(&aes_key, start)?,
            receive: ChainedCbc::new(&aes_key, start)?,
            send_mask: vec![0u8; hash.len()],
            receive_mask: vec![0u8; hash.len()],
        };
        sum.restart()?;
        Ok(sum)
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Checksum::Sha2 { hash, .. } => hash.len(),
            Checksum::Sha1 { .. } => Hash::Sha1.len(),
        }
    }

    /// Draws fresh sending and receiving keys from the generator: at the
    /// start and after a reset marker. The SHA-2 seed and masks carry
    /// over, as the server's do.
    pub(super) fn restart(&mut self) -> Result<(), Error> {
        match self {
            Checksum::Sha2 {
                prefix, seed, generator, send, receive, ..
            } => {
                generator.encrypt(seed);
                let mut key = [0u8; BLOCK];
                key.copy_from_slice(
                    seed.get(..BLOCK).unwrap_or(&[0u8; BLOCK]),
                );
                let mut iv = [0u8; BLOCK];
                iv.copy_from_slice(seed.get(BLOCK..).unwrap_or(&[0u8; BLOCK]));
                *generator = ChainedCbc::new(&key, iv)?;
                let slot = key
                    .get_mut(*prefix)
                    .ok_or_else(|| Error::nne_failed("bad checksum key"))?;
                *slot = SEND_TAG;
                *send = ChainedCbc::new(&key, iv)?;
                if let Some(slot) = key.get_mut(*prefix) {
                    *slot = RECEIVE_TAG;
                }
                *receive = ChainedCbc::new(&key, iv)?;
            }
            Checksum::Sha1 { prefix, generator, send, receive } => {
                let mut key = generator.keystream(*prefix);
                key.push(SEND_TAG);
                *send = Rc4::new(&key)?;
                if let Some(last) = key.last_mut() {
                    *last = RECEIVE_TAG;
                }
                *receive = Rc4::new(&key)?;
            }
        }
        Ok(())
    }

    /// The checksum to append to an outgoing packet's `data`.
    pub(super) fn outgoing(&mut self, data: &[u8]) -> Vec<u8> {
        match self {
            Checksum::Sha2 { hash, send, send_mask, .. } => {
                send.encrypt(send_mask);
                hash.digest(&[data, send_mask])
            }
            Checksum::Sha1 { send, .. } => {
                let mask = send.keystream(Hash::Sha1.len());
                Hash::Sha1.digest(&[data, &mask])
            }
        }
    }

    /// Whether `sum` is the checksum of an incoming packet's `data`.
    pub(super) fn incoming(&mut self, data: &[u8], sum: &[u8]) -> bool {
        let expected = match self {
            Checksum::Sha2 { hash, receive, receive_mask, .. } => {
                receive.encrypt(receive_mask);
                hash.digest(&[data, receive_mask])
            }
            Checksum::Sha1 { receive, .. } => {
                let mask = receive.keystream(Hash::Sha1.len());
                Hash::Sha1.digest(&[data, &mask])
            }
        };
        same(&expected, sum)
    }
}
