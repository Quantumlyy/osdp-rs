//! Type-state secure-channel state machine.
//!
//! # Spec: Annex D.4
//!
//! States are phantom-typed so that calling out-of-order is a *compile* error
//! rather than a runtime fault. Calls from any state may transition back to
//! [`Disconnected`] on error.
//!
//! See [`Session`] for the rendered state diagram.

use crate::command::SCrypt;
use crate::error::SecureSessionError;
use crate::reply::CCrypt;
use crate::reply::RMacI;
use crate::secure::crypto::{SessionKeys, client_cryptogram, initial_rmac, server_cryptogram};
use crate::secure::mac::cbc_mac;
use core::marker::PhantomData;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Phantom: session not started.
#[derive(Debug, Clone, Copy)]
pub struct Disconnected;
/// Phantom: ACU has sent CHLNG and is awaiting CCRYPT.
#[derive(Debug, Clone, Copy)]
pub struct Challenged;
/// Phantom: ACU has verified CCRYPT and is awaiting RMAC_I.
#[derive(Debug, Clone, Copy)]
pub struct Cryptogrammed;
/// Phantom: PD has received CHLNG and is awaiting SCRYPT.
#[derive(Debug, Clone, Copy)]
pub struct PdChallenged;
/// Phantom: SC fully established.
#[derive(Debug, Clone, Copy)]
pub struct Secure;

/// A received secure-channel MAC did not verify.
///
/// OSDP v2.2 Annex D.1.2 treats a correct CRC with an invalid MAC as lost
/// encryption synchronization. The secure-channel session is therefore
/// terminated and the reset [`Session<Disconnected>`] is returned so callers
/// must perform a fresh SCS-CS handshake before sending more secure traffic.
#[derive(Debug)]
pub struct MacVerifyError {
    /// Reset session retaining only the SCBK needed to start a new handshake.
    pub session: Session<Disconnected>,
    /// Verification failure reason.
    pub error: SecureSessionError,
}

/// Secure-channel session state.
///
/// The phantom parameter `S` tracks which step of the Annex D.4 handshake
/// the session is in. Each transition consumes the old `Session` and yields
/// a new one in the next state — calling methods out of order is therefore a
/// *compile* error rather than a runtime fault.
///
#[cfg_attr(feature = "_docs", aquamarine::aquamarine)]
/// ```mermaid
/// stateDiagram-v2
///     [*] --> Disconnected: new(scbk)
///     Disconnected --> Challenged: challenge(RND.A)
///     Disconnected --> PdChallenged: receive_challenge(RND.A, cUID, RND.B)
///     Challenged --> Cryptogrammed: receive_ccrypt(ccrypt) ✔
///     Challenged --> Disconnected: receive_ccrypt(ccrypt) ✘<br/>BadCryptogram
///     Cryptogrammed --> Secure: confirm_rmac_i(mac) ✔
///     Cryptogrammed --> Disconnected: confirm_rmac_i(mac) ✘<br/>BadCryptogram
///     PdChallenged --> Secure: receive_scrypt(scrypt) ✔
///     PdChallenged --> Disconnected: receive_scrypt(scrypt) ✘<br/>BadCryptogram
///     Secure --> Secure: mac() / verify() ✔<br/>seal_data() / open_data()
///     Secure --> Disconnected: verify() ✘<br/>BadCryptogram
/// ```
///
/// All fields are zeroized when the session is dropped (regardless of which
/// state it is in), so cancelled or panicking flows do not leave the SCBK or
/// derived material in memory. Note that `Clone` is preserved for ergonomic
/// fork-and-mirror flows: cloning duplicates the key material, and only the
/// dropped clone is zeroized — the surviving clone still holds keys until it
/// is dropped in turn.
/// Debug output omits all key material and session contents.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Session<S> {
    scbk: [u8; 16],
    rnd_a: [u8; 8],
    rnd_b: [u8; 8],
    cuid: [u8; 8],
    keys: SessionKeys,
    /// Last MAC received from the *other* device — used as ICV for the next
    /// outgoing MAC, per Annex D.5.
    last_their_mac: [u8; 16],
    #[zeroize(skip)]
    _state: PhantomData<S>,
}

impl<S> core::fmt::Debug for Session<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

impl<S> Session<S> {
    /// Carry every field forward into a new phantom state. Used for
    /// state transitions that do not mutate cryptographic material.
    ///
    /// Uses `core::mem::take` per field rather than direct moves because
    /// `Session` derives `ZeroizeOnDrop`, which adds a `Drop` impl and
    /// forbids moving out of fields. Each `take` leaves a zero in `self`,
    /// the new `Session` carries the original value, and the old `self` is
    /// then dropped (zeroizing already-zero memory — a no-op).
    fn transition<T>(mut self) -> Session<T> {
        Session {
            scbk: core::mem::take(&mut self.scbk),
            rnd_a: core::mem::take(&mut self.rnd_a),
            rnd_b: core::mem::take(&mut self.rnd_b),
            cuid: core::mem::take(&mut self.cuid),
            keys: core::mem::take(&mut self.keys),
            last_their_mac: core::mem::take(&mut self.last_their_mac),
            _state: PhantomData,
        }
    }

    /// Drop back to [`Disconnected`], wiping all derived material but keeping
    /// the SCBK so the caller can immediately re-handshake.
    pub(crate) fn reset(mut self) -> Session<Disconnected> {
        Session {
            scbk: core::mem::take(&mut self.scbk),
            rnd_a: [0; 8],
            rnd_b: [0; 8],
            cuid: [0; 8],
            keys: SessionKeys::default(),
            last_their_mac: [0; 16],
            _state: PhantomData,
        }
    }
}

impl Session<Disconnected> {
    /// Begin a new session, holding the SCBK we will use.
    ///
    /// # Example
    ///
    /// ```
    /// use osdp::secure::{SCBK_D, Session};
    /// use osdp::secure::session::Disconnected;
    /// let session = Session::<Disconnected>::new(SCBK_D);
    /// // The next step is `session.challenge(rnd_a)` once we've sent osdp_CHLNG.
    /// # let _ = session;
    /// ```
    pub fn new(scbk: [u8; 16]) -> Self {
        Self {
            scbk,
            rnd_a: [0; 8],
            rnd_b: [0; 8],
            cuid: [0; 8],
            keys: SessionKeys::default(),
            last_their_mac: [0; 16],
            _state: PhantomData,
        }
    }

    /// Move to [`Challenged`] by capturing the `RND.A` we are about to send.
    pub fn challenge(mut self, rnd_a: [u8; 8]) -> Session<Challenged> {
        self.rnd_a = rnd_a;
        self.transition()
    }

    /// PD-side SCS_11 handling: capture `RND.A`, `cUID`, and `RND.B`, then
    /// derive the session keys needed to emit `osdp_CCRYPT`.
    ///
    /// The caller selects SCBK vs SCBK-D by constructing this session with the
    /// desired key, and supplies `RND.B` from its platform RNG.
    ///
    /// # Spec: OSDP v2.2 Annex D.1.3.2, D.4.3
    pub fn receive_challenge(
        mut self,
        rnd_a: [u8; 8],
        cuid: [u8; 8],
        rnd_b: [u8; 8],
    ) -> Session<PdChallenged> {
        self.rnd_a = rnd_a;
        self.cuid = cuid;
        self.rnd_b = rnd_b;
        self.keys = SessionKeys::derive(&self.scbk, &self.rnd_a);
        self.transition()
    }
}

impl Session<Challenged> {
    /// Verify the PD's [`CCrypt`] and move to [`Cryptogrammed`].
    pub fn receive_ccrypt(
        mut self,
        ccrypt: &CCrypt,
    ) -> Result<Session<Cryptogrammed>, (Session<Disconnected>, SecureSessionError)> {
        self.cuid = ccrypt.cuid;
        self.rnd_b = ccrypt.rnd_b;
        self.keys = SessionKeys::derive(&self.scbk, &self.rnd_a);
        let expected = client_cryptogram(&self.keys.s_enc, &self.rnd_a, &self.rnd_b);
        if expected.ct_eq(&ccrypt.client_cryptogram).unwrap_u8() == 0 {
            return Err((self.reset(), SecureSessionError::BadCryptogram));
        }
        Ok(self.transition())
    }
}

impl Session<Cryptogrammed> {
    /// Compute the server cryptogram to ship in `osdp_SCRYPT`.
    pub fn server_cryptogram(&self) -> [u8; 16] {
        server_cryptogram(&self.keys.s_enc, &self.rnd_a, &self.rnd_b)
    }

    /// Initial R-MAC, computed from `S-MAC1`/`S-MAC2` over the server cryptogram.
    pub fn initial_rmac(&self) -> [u8; 16] {
        initial_rmac(
            &self.keys.s_mac1,
            &self.keys.s_mac2,
            &self.server_cryptogram(),
        )
    }

    /// PD echoed back our initial R-MAC; advance to fully [`Secure`].
    pub fn confirm_rmac_i(
        mut self,
        their_rmac_i: &[u8; 16],
    ) -> Result<Session<Secure>, (Session<Disconnected>, SecureSessionError)> {
        let mine = self.initial_rmac();
        if mine.ct_eq(their_rmac_i).unwrap_u8() == 0 {
            return Err((self.reset(), SecureSessionError::BadCryptogram));
        }
        self.last_their_mac = mine;
        Ok(self.transition())
    }
}

impl Session<PdChallenged> {
    /// Build the `osdp_CCRYPT` reply for SCS_12.
    ///
    /// # Spec: OSDP v2.2 Annex D.3.1, D.4.3
    pub fn ccrypt(&self) -> CCrypt {
        CCrypt {
            cuid: self.cuid,
            rnd_b: self.rnd_b,
            client_cryptogram: client_cryptogram(&self.keys.s_enc, &self.rnd_a, &self.rnd_b),
        }
    }

    /// Verify `osdp_SCRYPT` from SCS_13 and produce the `osdp_RMAC_I` reply
    /// for SCS_14.
    ///
    /// On success, the returned secure session is seeded with the initial
    /// R-MAC. On failure, derived keys are destroyed and the reset
    /// [`Session<Disconnected>`] is returned.
    ///
    /// # Spec: OSDP v2.2 Annex D.1.3.4, D.3.2, D.4.4
    pub fn receive_scrypt(
        mut self,
        scrypt: &SCrypt,
    ) -> Result<(Session<Secure>, RMacI), (Session<Disconnected>, SecureSessionError)> {
        let expected = server_cryptogram(&self.keys.s_enc, &self.rnd_a, &self.rnd_b);
        if expected.ct_eq(&scrypt.server_cryptogram).unwrap_u8() == 0 {
            return Err((self.reset(), SecureSessionError::BadCryptogram));
        }
        let r_mac_i = initial_rmac(
            &self.keys.s_mac1,
            &self.keys.s_mac2,
            &scrypt.server_cryptogram,
        );
        self.last_their_mac = r_mac_i;
        Ok((self.transition(), RMacI { r_mac_i }))
    }
}

impl Session<Secure> {
    /// Compute the MAC trailer for an outgoing packet body.
    ///
    /// `bytes` is the SOM..end-of-DATA region (as per [`super::mac::cbc_mac`]).
    pub fn mac(&mut self, bytes: &[u8]) -> [u8; 16] {
        let mac = cbc_mac(
            bytes,
            &self.last_their_mac,
            &self.keys.s_mac1,
            &self.keys.s_mac2,
        );
        self.last_their_mac = mac;
        mac
    }

    /// Verify a received MAC against our locally-computed value.
    #[allow(clippy::result_large_err)]
    pub fn verify(
        mut self,
        bytes: &[u8],
        wire_mac: &[u8; crate::packet::MAC_LEN],
    ) -> Result<Session<Secure>, MacVerifyError> {
        let computed = cbc_mac(
            bytes,
            &self.last_their_mac,
            &self.keys.s_mac1,
            &self.keys.s_mac2,
        );
        if computed[..crate::packet::MAC_LEN]
            .ct_eq(wire_mac)
            .unwrap_u8()
            == 0
        {
            // OSDP v2.2 Annex D.1.2 says a correct CRC with an invalid MAC
            // indicates encryption synchronization has been lost; the secure
            // session is terminated and session keys are destroyed. Consume
            // `self` so callers cannot accidentally continue using it.
            return Err(MacVerifyError {
                session: self.reset(),
                error: SecureSessionError::BadCryptogram,
            });
        }
        self.last_their_mac = computed;
        Ok(self)
    }

    /// Borrow the derived session keys (for AES-CBC DATA encryption).
    pub fn keys(&self) -> &SessionKeys {
        &self.keys
    }

    /// Last MAC the other end produced (used as encryption ICV per Annex D).
    pub fn last_other_mac(&self) -> &[u8; 16] {
        &self.last_their_mac
    }

    /// Encrypt `data` for an `SCS_17`/`SCS_18` payload using the current ICV
    /// (`!last_other_mac`). Returns the ciphertext (always padded to a 16-byte
    /// multiple).
    ///
    /// # Spec: Annex D.5
    pub fn seal_data(&self, data: &[u8]) -> alloc::vec::Vec<u8> {
        let iv = crate::secure::cipher::complement_icv(&self.last_their_mac);
        crate::secure::cipher::encrypt_data(&self.keys.s_enc, &iv, data)
    }

    /// Decrypt a payload received in an `SCS_17`/`SCS_18` packet, validating
    /// the 0x80 padding.
    ///
    /// # Spec: Annex D.5
    pub fn open_data(&self, ct: &[u8]) -> Result<alloc::vec::Vec<u8>, SecureSessionError> {
        let iv = crate::secure::cipher::complement_icv(&self.last_their_mac);
        crate::secure::cipher::decrypt_data(&self.keys.s_enc, &iv, ct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reply::CCrypt;

    #[test]
    fn handshake_happy_path() {
        let scbk = crate::secure::SCBK_D;
        let session = Session::<Disconnected>::new(scbk);

        let rnd_a = [1u8; 8];
        let session = session.challenge(rnd_a);

        let rnd_b = [2u8; 8];
        let cuid = [3u8; 8];
        let keys = crate::secure::crypto::SessionKeys::derive(&scbk, &rnd_a);
        let cc = crate::secure::crypto::client_cryptogram(&keys.s_enc, &rnd_a, &rnd_b);
        let ccrypt = CCrypt {
            cuid,
            rnd_b,
            client_cryptogram: cc,
        };
        let session = session.receive_ccrypt(&ccrypt).unwrap();

        let rmac = session.initial_rmac();
        let session = session.confirm_rmac_i(&rmac).unwrap();
        let _ = session.last_other_mac();
    }

    #[test]
    fn bad_mac_returns_to_disconnected() {
        let scbk = crate::secure::SCBK_D;
        let session = Session::<Disconnected>::new(scbk).challenge([1u8; 8]);
        let rnd_b = [2u8; 8];
        let keys = crate::secure::crypto::SessionKeys::derive(&scbk, &[1u8; 8]);
        let ccrypt = CCrypt {
            cuid: [3u8; 8],
            rnd_b,
            client_cryptogram: crate::secure::crypto::client_cryptogram(
                &keys.s_enc,
                &[1u8; 8],
                &rnd_b,
            ),
        };
        let session = session.receive_ccrypt(&ccrypt).unwrap();
        let rmac = session.initial_rmac();
        let session = session.confirm_rmac_i(&rmac).unwrap();

        let err = session
            .verify(b"message", &[0xFF; crate::packet::MAC_LEN])
            .unwrap_err();
        assert_eq!(err.error, SecureSessionError::BadCryptogram);
        let _restart = err.session.challenge([4u8; 8]);
    }

    #[test]
    fn bad_ccrypt_rejected() {
        let scbk = crate::secure::SCBK_D;
        let session = Session::<Disconnected>::new(scbk).challenge([0u8; 8]);
        let ccrypt = CCrypt {
            cuid: [0; 8],
            rnd_b: [0; 8],
            client_cryptogram: [0; 16],
        };
        let err = session.receive_ccrypt(&ccrypt).unwrap_err();
        assert_eq!(err.1, SecureSessionError::BadCryptogram);
    }

    #[test]
    fn pd_challenge_builds_ccrypt() {
        let scbk = crate::secure::SCBK_D;
        let rnd_a = [0x11u8; 8];
        let rnd_b = [0x22u8; 8];
        let cuid = [0x33u8; 8];
        let pd = Session::<Disconnected>::new(scbk).receive_challenge(rnd_a, cuid, rnd_b);

        let ccrypt = pd.ccrypt();
        let keys = crate::secure::crypto::SessionKeys::derive(&scbk, &rnd_a);
        assert_eq!(ccrypt.cuid, cuid);
        assert_eq!(ccrypt.rnd_b, rnd_b);
        assert_eq!(
            ccrypt.client_cryptogram,
            crate::secure::crypto::client_cryptogram(&keys.s_enc, &rnd_a, &rnd_b)
        );
    }

    #[test]
    fn pd_rejects_bad_server_cryptogram() {
        let pd = Session::<Disconnected>::new(crate::secure::SCBK_D).receive_challenge(
            [0x11u8; 8],
            [0x22u8; 8],
            [0x33u8; 8],
        );
        let bogus = SCrypt::new([0xFF; 16]);

        let err = pd.receive_scrypt(&bogus).unwrap_err();
        assert_eq!(err.1, SecureSessionError::BadCryptogram);
        let _restart = err.0.challenge([0x44; 8]);
    }

    #[test]
    fn pd_side_handshake_interoperates_with_acu_path() {
        let scbk = crate::secure::SCBK_D;
        let rnd_a = [0x11u8; 8];
        let rnd_b = [0x22u8; 8];
        let cuid = [0x33u8; 8];

        let acu = Session::<Disconnected>::new(scbk).challenge(rnd_a);
        let pd = Session::<Disconnected>::new(scbk).receive_challenge(rnd_a, cuid, rnd_b);
        let ccrypt = pd.ccrypt();

        let acu = acu.receive_ccrypt(&ccrypt).unwrap();
        let scrypt = SCrypt::new(acu.server_cryptogram());
        let (mut pd, rmac_i) = pd.receive_scrypt(&scrypt).unwrap();
        let mut acu = acu.confirm_rmac_i(&rmac_i.r_mac_i).unwrap();

        let acu_mac_full = acu.mac(b"first secure command");
        let mut acu_mac = [0u8; crate::packet::MAC_LEN];
        acu_mac.copy_from_slice(&acu_mac_full[..crate::packet::MAC_LEN]);
        pd = pd.verify(b"first secure command", &acu_mac).unwrap();

        let pd_mac_full = pd.mac(b"first secure reply");
        let mut pd_mac = [0u8; crate::packet::MAC_LEN];
        pd_mac.copy_from_slice(&pd_mac_full[..crate::packet::MAC_LEN]);
        let _acu = acu.verify(b"first secure reply", &pd_mac).unwrap();
    }
}
