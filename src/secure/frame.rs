//! Helpers for constructing and parsing fully-secured frames.
//!
//! These tie together [`super::session::Session<Secure>`], the
//! [`crate::packet::PacketBuilder`], and the AES-CBC payload codec into a
//! single ergonomic call.
//!
//! # Spec: Annex D.5

use crate::error::{Error, SecureSessionError};
use crate::packet::{Address, ControlByte, CtrlFlags, PacketBuilder, ParsedPacket, Scb, ScsType};
use crate::secure::cipher::{complement_icv, decrypt_data};
use crate::secure::session::{Disconnected, Secure, Session};
use alloc::vec::Vec;

/// What kind of secured frame we're building.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// ACU → PD: produces SCS_15 (mac-only) or SCS_17 (encrypted+mac).
    AcuToPd,
    /// PD → ACU: produces SCS_16 (mac-only) or SCS_18 (encrypted+mac).
    PdToAcu,
}

impl Direction {
    /// Pick the SCS type based on whether the payload should be encrypted.
    pub const fn scs_for(self, encrypt: bool) -> ScsType {
        match (self, encrypt) {
            (Self::AcuToPd, false) => ScsType::Scs15,
            (Self::AcuToPd, true) => ScsType::Scs17,
            (Self::PdToAcu, false) => ScsType::Scs16,
            (Self::PdToAcu, true) => ScsType::Scs18,
        }
    }
}

/// Successful secure-frame unwrap: the advanced session and plaintext DATA.
pub type UnsealedFrame = (Session<Secure>, Vec<u8>);

/// Failed secure-frame unwrap: the reset session and the failure reason.
#[derive(Debug)]
pub struct UnsealError {
    /// Reset session retaining only the SCBK needed to start a new handshake.
    pub session: Session<Disconnected>,
    /// Frame verification or decoding failure.
    pub error: Error,
}

/// Build a fully-secured packet (SCB + optional encryption + MAC + trailer).
///
/// `data` is the *plaintext* DATA payload — it will be AES-CBC encrypted with
/// the current ICV if `encrypt` is true. The `code` byte is *not* encrypted
/// (it sits in front of DATA in the wire layout).
pub fn seal(
    session: &mut Session<Secure>,
    addr: Address,
    sqn: crate::packet::Sqn,
    direction: Direction,
    encrypt: bool,
    code: u8,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let ty = direction.scs_for(encrypt);
    if !encrypt && !data.is_empty() {
        // OSDP v2.2 Annex D.1.4.1/D.1.5 permit SCS_15/SCS_16 plaintext
        // DATA only for testing; normal production use should reject it. The
        // high-level frame helper is the production-safe path, so callers that
        // need test vectors must construct those packets at the lower packet
        // layer explicitly.
        return Err(Error::SecureSession(
            SecureSessionError::PlaintextDataNotAllowed,
        ));
    }
    if encrypt && data.is_empty() {
        // OSDP v2.2 Annex D.1.4 uses SCS_15/SCS_16 when there is no DATA
        // payload and reserves SCS_17/SCS_18 for non-empty encrypted DATA.
        return Err(Error::SecureSession(SecureSessionError::BadTransition));
    }
    let scb = Scb::new(ty, []);
    let payload: Vec<u8> = if encrypt {
        session.seal_data(data)
    } else {
        data.to_vec()
    };
    let builder = PacketBuilder {
        addr,
        ctrl: ControlByte::new(sqn, CtrlFlags::USE_CRC | CtrlFlags::HAS_SCB),
        scb: Some(scb),
        code,
        data: payload,
    };
    builder.encode_with_mac(|bytes| {
        let full = session.mac(bytes);
        let mut tag = [0u8; crate::packet::MAC_LEN];
        tag.copy_from_slice(&full[..crate::packet::MAC_LEN]);
        tag
    })
}

/// Verify the MAC on `parsed` and (if SCS_17/18) decrypt the DATA payload.
///
/// The caller is expected to first run [`ParsedPacket::parse`] and verify
/// that a [`crate::packet::ScsType`] is present and is one of `SCS_15..=18`.
#[allow(clippy::result_large_err)]
pub fn unseal(
    session: Session<Secure>,
    parsed: &ParsedPacket<'_>,
    raw: &[u8],
) -> Result<UnsealedFrame, UnsealError> {
    let scb = match parsed.scb {
        Some(scb) => scb,
        None => {
            return Err(UnsealError {
                session: session.reset(),
                error: Error::SecureSession(SecureSessionError::NotSecure),
            });
        }
    };
    if !scb.ty.has_mac() {
        return Err(UnsealError {
            session: session.reset(),
            error: Error::SecureSession(SecureSessionError::NotSecure),
        });
    }
    if !scb.data.is_empty() {
        return Err(UnsealError {
            session: session.reset(),
            error: Error::BadSecurityBlockLength(scb.ty.as_byte()),
        });
    }
    let trailer_len = if parsed.ctrl.use_crc() { 2 } else { 1 };
    let mac_offset = match raw.len().checked_sub(trailer_len + crate::packet::MAC_LEN) {
        Some(offset) => offset,
        None => {
            return Err(UnsealError {
                session: session.reset(),
                error: Error::ShortMac,
            });
        }
    };
    let mac_bytes = match parsed.mac {
        Some(mac) => mac,
        None => {
            return Err(UnsealError {
                session: session.reset(),
                error: Error::ShortMac,
            });
        }
    };

    // OSDP v2.2 Annex D.6.1 unwrap steps 2-4 verify the secure message
    // block MAC before decrypting SCS_17/SCS_18 DATA. Keep the pre-
    // verification ICV because Annex D.6 wrap step 5 derives encrypted DATA's
    // CBC ICV from the last MAC received from the peer; `verify` advances
    // that rolling MAC on success.
    let decrypt_iv = complement_icv(session.last_other_mac());
    let session = session
        .verify(&raw[..mac_offset], &mac_bytes)
        .map_err(|err| UnsealError {
            session: err.session,
            error: Error::from(err.error),
        })?;
    if !scb.ty.is_encrypted() && !parsed.data.is_empty() {
        // OSDP v2.2 Annex D.1.4.1/D.1.5 allow SCS_15/SCS_16 plaintext DATA
        // only as a test mode. After authenticating the MAC, keep this
        // high-level helper production-safe by rejecting unencrypted DATA.
        return Err(UnsealError {
            session: session.reset(),
            error: Error::SecureSession(SecureSessionError::PlaintextDataNotAllowed),
        });
    }
    let plaintext = if scb.ty.is_encrypted() {
        match decrypt_data(&session.keys().s_enc, &decrypt_iv, parsed.data) {
            Ok(plaintext) => plaintext,
            Err(err) => {
                return Err(UnsealError {
                    session: session.reset(),
                    error: Error::from(err),
                });
            }
        }
    } else {
        parsed.data.to_vec()
    };
    Ok((session, plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Sqn;
    use crate::reply::CCrypt;
    use crate::secure::SCBK_D;
    use crate::secure::crypto::{SessionKeys, client_cryptogram};
    use crate::secure::session::{Disconnected, Session};

    fn handshake_pair() -> (Session<Secure>, Session<Secure>) {
        // ACU side
        let acu = Session::<Disconnected>::new(SCBK_D);
        let rnd_a = [0xAAu8; 8];
        let acu = acu.challenge(rnd_a);

        // PD side computes the same things to mirror state.
        let rnd_b = [0xBBu8; 8];
        let cuid = [0xCCu8; 8];
        let keys = SessionKeys::derive(&SCBK_D, &rnd_a);
        let cc = client_cryptogram(&keys.s_enc, &rnd_a, &rnd_b);

        let acu = acu
            .receive_ccrypt(&CCrypt {
                cuid,
                rnd_b,
                client_cryptogram: cc,
            })
            .unwrap();
        let rmac = acu.initial_rmac();
        let acu = acu.confirm_rmac_i(&rmac).unwrap();

        // PD side mirror: Disconnected → Challenged → Cryptogrammed → Secure
        let pd = Session::<Disconnected>::new(SCBK_D).challenge(rnd_a);
        let pd = pd
            .receive_ccrypt(&CCrypt {
                cuid,
                rnd_b,
                client_cryptogram: cc,
            })
            .unwrap();
        let pd_rmac = pd.initial_rmac();
        let pd = pd.confirm_rmac_i(&pd_rmac).unwrap();

        // Both sides agree on the same initial R-MAC seed.
        assert_eq!(rmac, pd_rmac);
        (acu, pd)
    }

    #[test]
    fn seal_then_unseal_mac_only() {
        let (mut acu, pd) = handshake_pair();
        let bytes = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(1).unwrap(),
            Direction::AcuToPd,
            false,
            0x60, // POLL
            &[],
        )
        .unwrap();
        let (parsed, _used) = ParsedPacket::parse(&bytes).unwrap();
        let (_pd, plain) = unseal(pd, &parsed, &bytes).unwrap();
        assert!(plain.is_empty());
    }

    #[test]
    fn seal_rejects_plaintext_command_data() {
        let (mut acu, _pd) = handshake_pair();
        let err = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(1).unwrap(),
            Direction::AcuToPd,
            false,
            0x6E,
            b"plaintext command data",
        )
        .unwrap_err();

        assert!(matches!(
            err,
            Error::SecureSession(SecureSessionError::PlaintextDataNotAllowed)
        ));
    }

    #[test]
    fn seal_rejects_plaintext_reply_data() {
        let (_acu, mut pd) = handshake_pair();
        let err = seal(
            &mut pd,
            Address::pd(0x05).unwrap(),
            Sqn::new(1).unwrap(),
            Direction::PdToAcu,
            false,
            0x45,
            b"plaintext reply data",
        )
        .unwrap_err();

        assert!(matches!(
            err,
            Error::SecureSession(SecureSessionError::PlaintextDataNotAllowed)
        ));
    }

    #[test]
    fn unseal_rejects_plaintext_data_in_mac_only_frame() {
        let (mut acu, pd) = handshake_pair();
        let builder = PacketBuilder {
            addr: Address::pd(0x05).unwrap(),
            ctrl: ControlByte::new(
                Sqn::new(1).unwrap(),
                CtrlFlags::USE_CRC | CtrlFlags::HAS_SCB,
            ),
            scb: Some(Scb::new(ScsType::Scs15, [])),
            code: 0x6E,
            data: b"plaintext command data".to_vec(),
        };
        let bytes = builder
            .encode_with_mac(|bytes| {
                let full = acu.mac(bytes);
                let mut tag = [0u8; crate::packet::MAC_LEN];
                tag.copy_from_slice(&full[..crate::packet::MAC_LEN]);
                tag
            })
            .unwrap();

        let (parsed, _used) = ParsedPacket::parse(&bytes).unwrap();
        let err = unseal(pd, &parsed, &bytes).unwrap_err();
        assert!(matches!(
            err.error,
            Error::SecureSession(SecureSessionError::PlaintextDataNotAllowed)
        ));
    }

    #[test]
    fn seal_rejects_empty_encrypted_data() {
        let (mut acu, _pd) = handshake_pair();
        let err = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(1).unwrap(),
            Direction::AcuToPd,
            true,
            0x60,
            &[],
        )
        .unwrap_err();

        assert!(matches!(
            err,
            Error::SecureSession(SecureSessionError::BadTransition)
        ));
    }

    #[test]
    fn unseal_rejects_non_empty_scb_data_for_scs15_to_18() {
        let (mut acu, pd) = handshake_pair();
        let builder = PacketBuilder {
            addr: Address::pd(0x05).unwrap(),
            ctrl: ControlByte::new(
                Sqn::new(1).unwrap(),
                CtrlFlags::USE_CRC | CtrlFlags::HAS_SCB,
            ),
            scb: Some(Scb::new(ScsType::Scs15, [0x01])),
            code: 0x60,
            data: Vec::new(),
        };
        let bytes = builder
            .encode_with_mac(|bytes| {
                let full = acu.mac(bytes);
                let mut tag = [0u8; crate::packet::MAC_LEN];
                tag.copy_from_slice(&full[..crate::packet::MAC_LEN]);
                tag
            })
            .unwrap();

        let (parsed, _used) = ParsedPacket::parse(&bytes).unwrap();
        let err = unseal(pd, &parsed, &bytes).unwrap_err();
        assert!(matches!(err.error, Error::BadSecurityBlockLength(0x15)));
    }

    #[test]
    fn seal_then_unseal_encrypted() {
        let (mut acu, pd) = handshake_pair();
        let payload = b"sensitive command data";
        let bytes = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(2).unwrap(),
            Direction::AcuToPd,
            true,
            0x6E, // COMSET
            payload,
        )
        .unwrap();
        let (parsed, _used) = ParsedPacket::parse(&bytes).unwrap();
        // The on-wire DATA is the ciphertext, padded to 16-byte multiple.
        assert_eq!(parsed.data.len() % 16, 0);
        assert_ne!(parsed.data, payload);

        let (_pd, plain) = unseal(pd, &parsed, &bytes).unwrap();
        assert_eq!(plain, payload);
    }

    #[test]
    fn tampered_mac_rejected() {
        let (mut acu, pd) = handshake_pair();
        let mut bytes = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(1).unwrap(),
            Direction::AcuToPd,
            false, // mac-only so we don't have the larger encrypt-then-mac surface
            0x60,
            &[],
        )
        .unwrap();
        // Flip a MAC byte and re-CRC so the parser accepts the frame.
        let n = bytes.len();
        let mac_byte = n - 2 - 4; // skip CRC (2) and target the last MAC byte
        bytes[mac_byte] ^= 0x01;
        let crc = crate::packet::crc16(&bytes[..n - 2]);
        bytes[n - 2..].copy_from_slice(&crc.to_le_bytes());

        let (parsed, _used) = ParsedPacket::parse(&bytes).unwrap();
        let err = unseal(pd, &parsed, &bytes).unwrap_err();
        assert!(matches!(err.error, Error::SecureSession(_)));
        let _restart = err.session.challenge([0x11; 8]);
    }

    #[test]
    fn tampered_encrypted_data_reports_mac_failure_before_padding() {
        let (mut acu, pd) = handshake_pair();
        let mut bytes = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(3).unwrap(),
            Direction::AcuToPd,
            true,
            0x6E,
            b"sensitive command data",
        )
        .unwrap();

        let (parsed, _used) = ParsedPacket::parse(&bytes).unwrap();
        let data_offset = parsed.data.as_ptr() as usize - bytes.as_ptr() as usize;
        let data_len = parsed.data.len();
        let n = bytes.len();

        // Corrupt the final ciphertext block and recompute only the packet
        // CRC so the packet parser accepts the frame. Per OSDP v2.2 Annex
        // D.6.1 unwrap steps 2-4, the receiver authenticates the secure
        // message block before decrypting SCS_17/SCS_18 DATA, so this must
        // fail as a bad MAC rather than exposing whether padding was valid.
        bytes[data_offset + data_len - 1] ^= 0x01;
        let crc = crate::packet::crc16(&bytes[..n - 2]);
        bytes[n - 2..].copy_from_slice(&crc.to_le_bytes());

        let (parsed, _used) = ParsedPacket::parse(&bytes).unwrap();
        let err = unseal(pd, &parsed, &bytes).unwrap_err();
        assert!(matches!(
            err.error,
            Error::SecureSession(SecureSessionError::BadCryptogram)
        ));
    }
}
