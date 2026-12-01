//! PD (Peripheral Device) driver — receives commands from the ACU,
//! manages optional Annex D Secure Channel sessions, and dispatches commands
//! to a caller-supplied [`PdHandler`].

use crate::clock::Clock;
use crate::command::{Command, CommandCode};
use crate::error::Error;
use crate::packet::{Address, ControlByte, CtrlFlags, PacketBuilder, ParsedPacket, Sqn};
use crate::reply::Reply;
use crate::transport::Transport;
use alloc::vec::Vec;

#[cfg(feature = "secure-channel")]
use crate::command::{Chlng, SCrypt};
#[cfg(feature = "secure-channel")]
use crate::packet::{Scb, ScsType};
#[cfg(feature = "secure-channel")]
use crate::reply::{Nak, NakErrorCode};
#[cfg(feature = "secure-channel")]
use crate::secure::{PdChallenged, Secure, SecureRandom, Session, frame};
#[cfg(feature = "secure-channel")]
use zeroize::Zeroize;

/// Trait for PD-side application logic. Each incoming command becomes a
/// method call; the handler returns the reply to emit.
pub trait PdHandler {
    /// Dispatch a fully-decoded command and return the reply payload.
    fn on_command(&mut self, command: &Command) -> Reply;
}

/// Secure-channel key selector from SCS handshake `SEC_BLK_DATA[0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdSecureKey {
    /// Current SCBK selected by `SEC_BLK_DATA[0] == 1`.
    Scbk,
    /// Installation default SCBK-D selected by `SEC_BLK_DATA[0] == 0`.
    ScbkD,
}

impl PdSecureKey {
    #[cfg(feature = "secure-channel")]
    fn from_scb_data(code: CommandCode, data: &[u8]) -> Result<Self, Error> {
        match data {
            [0] => Ok(Self::ScbkD),
            [1] => Ok(Self::Scbk),
            _ => Err(Error::MalformedPayload {
                code: code.as_byte(),
                reason: "SCS handshake SEC_BLK_DATA must be exactly [0] or [1]",
            }),
        }
    }

    #[cfg(feature = "secure-channel")]
    const fn as_scb_data(self) -> [u8; 1] {
        match self {
            Self::ScbkD => [0],
            Self::Scbk => [1],
        }
    }
}

/// Application-owned PD key policy for secure-channel handshakes.
///
/// The PD driver does not store SCBKs or install-mode policy. During SCS_11 it
/// asks this provider for the key selected by the ACU's `SEC_BLK_DATA[0]`.
pub trait PdSecureKeyProvider {
    /// Return key material for `selection`, or `None` to deny SCS-CS startup.
    fn secure_key_for(&mut self, selection: PdSecureKey) -> Option<[u8; 16]>;
}

impl<K: PdSecureKeyProvider + ?Sized> PdSecureKeyProvider for &mut K {
    fn secure_key_for(&mut self, selection: PdSecureKey) -> Option<[u8; 16]> {
        (**self).secure_key_for(selection)
    }
}

/// Default PD key provider used by plaintext-only [`Pd`] instances.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPdSecureKeyProvider;

impl PdSecureKeyProvider for NoPdSecureKeyProvider {
    fn secure_key_for(&mut self, _selection: PdSecureKey) -> Option<[u8; 16]> {
        None
    }
}

/// Static secure-channel identity used by the PD handshake.
#[cfg(feature = "secure-channel")]
#[cfg_attr(docsrs, doc(cfg(feature = "secure-channel")))]
#[derive(Debug, Clone, Copy)]
pub struct PdSecureConfig {
    /// PD client identifier sent in `osdp_CCRYPT`.
    pub cuid: [u8; 8],
}

#[cfg(feature = "secure-channel")]
enum PdSecureState {
    Challenged {
        session: Session<PdChallenged>,
        key: PdSecureKey,
    },
    Secure(Session<Secure>),
}

#[cfg(feature = "secure-channel")]
const SCS14_STATUS_SUCCESS: [u8; 1] = [0x01];

/// PD driver.
pub struct Pd<T: Transport, C: Clock, H: PdHandler, K: PdSecureKeyProvider = NoPdSecureKeyProvider>
{
    transport: T,
    #[allow(dead_code)]
    clock: C,
    /// PD's own bus address.
    pub address: u8,
    /// Whether to advertise CRC trailers in replies.
    pub use_crc: bool,
    /// Inactivity timeout for incomplete and established secure sessions (ms).
    ///
    /// Defaults to [`crate::OFFLINE_THRESHOLD_MS`] (8 seconds). Set to `0` to
    /// disable automatic expiration. Changes take effect on the next poll,
    /// measured from the last fresh handshake step or authenticated command;
    /// changing this value does not restart the timer.
    #[cfg(feature = "secure-channel")]
    #[cfg_attr(docsrs, doc(cfg(feature = "secure-channel")))]
    pub secure_timeout_ms: u32,
    handler: H,
    rx_buf: Vec<u8>,
    /// Last SQN we acted upon.
    last_sqn: Option<u8>,
    /// Last accepted request frame (so duplicate secure SQNs can be authenticated by exact replay).
    #[cfg(feature = "secure-channel")]
    last_request: Option<Vec<u8>>,
    /// Last reply we sent (so we can repeat it on a duplicate SQN).
    last_reply: Option<Vec<u8>>,
    #[cfg(feature = "secure-channel")]
    secure_config: Option<PdSecureConfig>,
    #[cfg(feature = "secure-channel")]
    secure_state: Option<PdSecureState>,
    #[cfg(feature = "secure-channel")]
    last_secure_activity_ms: u64,
    #[cfg_attr(not(feature = "secure-channel"), allow(dead_code))]
    secure_keys: K,
}

impl<T: Transport, C: Clock, H: PdHandler> Pd<T, C, H, NoPdSecureKeyProvider> {
    /// New driver.
    pub fn new(transport: T, clock: C, address: u8, handler: H) -> Self {
        Self {
            transport,
            clock,
            address,
            use_crc: true,
            #[cfg(feature = "secure-channel")]
            secure_timeout_ms: crate::OFFLINE_THRESHOLD_MS,
            handler,
            rx_buf: Vec::with_capacity(crate::MAX_BUS_PACKET),
            last_sqn: None,
            #[cfg(feature = "secure-channel")]
            last_request: None,
            last_reply: None,
            #[cfg(feature = "secure-channel")]
            secure_config: None,
            #[cfg(feature = "secure-channel")]
            secure_state: None,
            #[cfg(feature = "secure-channel")]
            last_secure_activity_ms: 0,
            secure_keys: NoPdSecureKeyProvider,
        }
    }
}

impl<T: Transport, C: Clock, H: PdHandler, K: PdSecureKeyProvider> Pd<T, C, H, K> {
    /// Enable PD-side secure-channel handshake handling.
    ///
    /// KEYSET is dispatched only after secure-channel authentication. Installation
    /// with SCBK-D must also complete a handshake; plaintext KEYSET is rejected.
    #[cfg(feature = "secure-channel")]
    #[cfg_attr(docsrs, doc(cfg(feature = "secure-channel")))]
    pub fn with_secure_channel<N: PdSecureKeyProvider>(
        self,
        config: PdSecureConfig,
        secure_keys: N,
    ) -> Pd<T, C, H, N> {
        Pd {
            transport: self.transport,
            clock: self.clock,
            address: self.address,
            use_crc: self.use_crc,
            secure_timeout_ms: self.secure_timeout_ms,
            handler: self.handler,
            rx_buf: self.rx_buf,
            last_sqn: self.last_sqn,
            last_request: self.last_request,
            last_reply: self.last_reply,
            secure_config: Some(config),
            secure_state: None,
            last_secure_activity_ms: 0,
            secure_keys,
        }
    }

    /// Borrow the underlying transport.
    pub fn transport(&mut self) -> &mut T {
        &mut self.transport
    }

    /// True once the PD has completed SCS-CS and holds an active secure session.
    #[cfg(feature = "secure-channel")]
    #[cfg_attr(docsrs, doc(cfg(feature = "secure-channel")))]
    pub fn is_secure(&self) -> bool {
        self.is_secure_session_established()
    }

    /// Drain whatever bytes the transport has, dispatch the next complete
    /// command, and reply on the wire if there is one.
    ///
    /// Returns `Ok(true)` if a packet was processed, `Ok(false)` if more
    /// bytes are required.
    ///
    /// With secure-channel support, polling expires incomplete and established
    /// sessions according to `secure_timeout_ms` (8 seconds by default, `0` to
    /// disable). Fresh handshake steps and authenticated commands restart the
    /// timer; duplicate replays do not extend the deadline.
    pub fn poll_once(&mut self) -> Result<bool, Error> {
        #[cfg(feature = "secure-channel")]
        {
            self.poll_once_inner(None)
        }
        #[cfg(not(feature = "secure-channel"))]
        {
            self.poll_once_inner()
        }
    }

    /// Like [`Self::poll_once`], but supplies a cryptographic random source
    /// for secure-channel handshakes.
    ///
    /// OSDP v2.2 Annex D.1.3.2 requires the PD to generate `RND.B` for
    /// SCS_12. Borrowing the RNG at the call site keeps the driver compatible
    /// with embedded/RTIC resource ownership.
    #[cfg(feature = "secure-channel")]
    #[cfg_attr(docsrs, doc(cfg(feature = "secure-channel")))]
    pub fn poll_once_with_rng<R: SecureRandom + ?Sized>(
        &mut self,
        mut rng: &mut R,
    ) -> Result<bool, Error> {
        self.poll_once_inner(Some(&mut rng))
    }

    #[cfg(feature = "secure-channel")]
    fn clear_reply_cache(&mut self) {
        self.last_sqn = None;
        self.last_request = None;
        self.last_reply = None;
    }

    fn poll_once_inner(
        &mut self,
        #[cfg(feature = "secure-channel")] mut rng: Option<&mut dyn SecureRandom>,
    ) -> Result<bool, Error> {
        let mut tmp = [0u8; 64];
        let read_result = self.transport.read(&mut tmp);
        // Check after a possibly blocking read, but before accepting even a
        // cached retry. Also expire on idle polls and transport read errors.
        #[cfg(feature = "secure-channel")]
        if self.secure_state.is_some()
            && self.secure_timeout_ms != 0
            && self
                .clock
                .now_ms()
                .saturating_sub(self.last_secure_activity_ms)
                >= self.secure_timeout_ms as u64
        {
            self.secure_state = None;
            self.clear_reply_cache();
        }
        let n = read_result?;
        if n > 0 {
            self.rx_buf.extend_from_slice(&tmp[..n]);
        }

        while let Some(som_pos) = self.rx_buf.iter().position(|&b| b == crate::SOM) {
            self.rx_buf.drain(..som_pos);
            match ParsedPacket::parse(&self.rx_buf) {
                Ok((parsed, used)) => {
                    if parsed.addr.is_reply() {
                        // Reply frame from another PD (or our own echo) — drop.
                        self.rx_buf.drain(..used);
                        continue;
                    }
                    let pd_addr = parsed.addr.pd_addr();
                    let is_broadcast = parsed.addr.is_broadcast();
                    if pd_addr != self.address && !is_broadcast {
                        // Not for us — drop and resume.
                        self.rx_buf.drain(..used);
                        continue;
                    }
                    let code = CommandCode::from_byte(parsed.code)?;
                    let sqn = parsed.ctrl.sqn.value();
                    let cmd_data = parsed.data.to_vec();
                    #[cfg(feature = "secure-channel")]
                    let scb = parsed.scb.map(Scb::from);
                    #[cfg(feature = "secure-channel")]
                    let raw_packet = self.rx_buf[..used].to_vec();
                    let used_len = used;
                    self.rx_buf.drain(..used_len);

                    // A fresh SCS_11 challenge with a different frame (or after
                    // an ACU reset at SQN=0) always starts a new handshake
                    // rather than replaying a prior cached reply.
                    #[cfg(feature = "secure-channel")]
                    let is_fresh_scs11 = matches!(
                        (scb.as_ref().map(|s| s.ty), code),
                        (Some(ScsType::Scs11), CommandCode::Chlng)
                    ) && self.last_request.as_deref()
                        != Some(raw_packet.as_slice());

                    #[cfg(not(feature = "secure-channel"))]
                    let is_fresh_scs11 = false;

                    if Some(sqn) == self.last_sqn && !is_fresh_scs11 {
                        #[cfg(feature = "secure-channel")]
                        if self.is_secure_session_established() {
                            if self.last_request.as_deref() == Some(raw_packet.as_slice()) {
                                if let Some(reply) = &self.last_reply {
                                    let r = reply.clone();
                                    self.transport.write_all(&r)?;
                                }
                                return Ok(true);
                            }
                            self.reject_secure_duplicate(scb.as_ref(), &raw_packet)?;
                            return Err(Error::SecureSession(
                                crate::error::SecureSessionError::BadTransition,
                            ));
                        } else {
                            // OSDP v2.2 §5.7/Table 2 asks the PD to repeat
                            // its prior reply for a duplicate SQN. Before
                            // SCS-CS completes, there is no secure MAC to
                            // authenticate first.
                            if let Some(reply) = &self.last_reply {
                                let r = reply.clone();
                                self.transport.write_all(&r)?;
                            }
                            return Ok(true);
                        }
                        #[cfg(not(feature = "secure-channel"))]
                        {
                            // ACU is asking for a reply repeat.
                            if let Some(reply) = &self.last_reply {
                                let r = reply.clone();
                                self.transport.write_all(&r)?;
                            }
                            return Ok(true);
                        }
                    }

                    #[cfg(feature = "secure-channel")]
                    if scb.is_some() && is_broadcast {
                        // OSDP v2.2 Annex D does not allow Secure Channel
                        // handshakes or secured traffic on the broadcast address.
                        return Err(Error::BadAddress(crate::BROADCAST_ADDR));
                    }

                    #[cfg(feature = "secure-channel")]
                    if let Some(bytes) = self.handle_secure_handshake(
                        sqn,
                        scb.as_ref(),
                        code,
                        &cmd_data,
                        rng.take(),
                    )? {
                        // The handshake state has already advanced. Cache its
                        // reply even if the write fails, so an identical retry
                        // can finish the same handshake without another transition.
                        self.last_sqn = Some(sqn);
                        self.last_request = Some(raw_packet);
                        self.last_reply = Some(bytes.clone());
                        self.last_secure_activity_ms = self.clock.now_ms();
                        self.transport.write_all(&bytes)?;
                        return Ok(true);
                    }

                    #[cfg(feature = "secure-channel")]
                    let pre_command_session = match &self.secure_state {
                        Some(PdSecureState::Secure(session)) => Some(session.clone()),
                        _ => None,
                    };

                    #[cfg(feature = "secure-channel")]
                    let cmd_data = {
                        let mut data = cmd_data;
                        if self.is_secure_session_established() {
                            match scb.as_ref().map(|scb| scb.ty) {
                                Some(ScsType::Scs15 | ScsType::Scs17) => {
                                    data = self.unseal_secure_command(&raw_packet)?;
                                }
                                _ => {
                                    // OSDP v2.2 Annex D.1.4 requires all
                                    // post-SCS-CS messages from the ACU to
                                    // carry SCS_15 or SCS_17. Anything else
                                    // is unauthenticated traffic and must not
                                    // reach the application handler.
                                    return Err(Error::SecureSession(
                                        crate::error::SecureSessionError::NotSecure,
                                    ));
                                }
                            }
                        } else if let Some(scb) = scb.as_ref() {
                            // Reject SCB-bearing frames (e.g. unsolicited
                            // SCS_15/SCS_17 or SCS_11/SCS_13 when secure
                            // channel is disabled) rather than dispatching raw
                            // or encrypted bytes to PdHandler.
                            return Err(Error::BadSecurityBlock(scb.ty.as_byte()));
                        } else if self.secure_config.is_some() && code == CommandCode::KeySet {
                            // A fresh CHLNG is not proof of key ownership. Do not
                            // let an incomplete handshake authorize key replacement.
                            return Err(Error::SecureSession(
                                crate::error::SecureSessionError::NotSecure,
                            ));
                        }
                        data
                    };

                    #[cfg(feature = "secure-channel")]
                    let command = match Command::decode(code, &cmd_data) {
                        Ok(command) => command,
                        Err(err) => {
                            if let Some(session) = pre_command_session {
                                self.secure_state = Some(PdSecureState::Secure(session));
                            }
                            return Err(err);
                        }
                    };
                    #[cfg(not(feature = "secure-channel"))]
                    let command = Command::decode(code, &cmd_data)?;
                    let reply = self.handler.on_command(&command);
                    if matches!(reply, Reply::Busy(_)) {
                        // OSDP v2.2 §7.18: osdp_BUSY is sent outside the
                        // secure channel with SQN=0, does not advance the
                        // rolling MAC chain, and must not overwrite the reply
                        // cache.
                        #[cfg(feature = "secure-channel")]
                        if let Some(session) = pre_command_session {
                            self.secure_state = Some(PdSecureState::Secure(session));
                        }
                        let bytes = self.encode_reply(0, &reply)?;
                        self.transport.write_all(&bytes)?;
                        let _ = self.clock.now_ms();
                        return Ok(true);
                    }
                    #[cfg(feature = "secure-channel")]
                    let bytes = {
                        let (bytes, next_session) =
                            match self.encode_reply_secure_if_established(sqn, &reply) {
                                Ok(res) => res,
                                Err(err) => {
                                    if let Some(session) = pre_command_session {
                                        self.secure_state = Some(PdSecureState::Secure(session));
                                    }
                                    return Err(err);
                                }
                            };
                        if let Some(session) = next_session {
                            self.secure_state = Some(PdSecureState::Secure(session));
                        }
                        bytes
                    };
                    #[cfg(not(feature = "secure-channel"))]
                    let bytes = self.encode_reply(sqn, &reply)?;
                    // The handler has acted and the reply is sealed. Keep both
                    // the advanced session and duplicate cache even if the write
                    // fails: the reply may have arrived, or need an exact replay.
                    self.last_sqn = Some(sqn);
                    #[cfg(feature = "secure-channel")]
                    {
                        self.last_request = Some(raw_packet);
                    }
                    self.last_reply = Some(bytes.clone());
                    self.transport.write_all(&bytes)?;
                    let _ = self.clock.now_ms();
                    return Ok(true);
                }
                Err(Error::Truncated { .. }) => return Ok(false),
                Err(Error::BadSom(_)) => {
                    self.rx_buf.remove(0);
                    continue;
                }
                Err(other) => return Err(other),
            }
        }

        Ok(false)
    }

    fn encode_reply(&self, sqn: u8, reply: &Reply) -> Result<Vec<u8>, Error> {
        let addr = Address::reply(self.address)?;
        let ctrl = ControlByte::new(
            Sqn::new(sqn)?,
            if self.use_crc {
                CtrlFlags::USE_CRC
            } else {
                CtrlFlags::empty()
            },
        );
        let data = reply.encode_data()?;
        PacketBuilder::plain(addr, ctrl, reply.code().as_byte(), data).encode()
    }

    #[cfg(feature = "secure-channel")]
    fn encode_reply_secure_if_established(
        &self,
        sqn: u8,
        reply: &Reply,
    ) -> Result<(Vec<u8>, Option<Session<Secure>>), Error> {
        let Some(PdSecureState::Secure(session)) = self.secure_state.as_ref() else {
            return Ok((self.encode_reply(sqn, reply)?, None));
        };
        let addr = Address::reply(self.address)?;
        let sqn = Sqn::new(sqn)?;
        let data = reply.encode_data()?;
        let mut next_session = session.clone();
        let bytes = frame::seal(
            &mut next_session,
            addr,
            sqn,
            frame::Direction::PdToAcu,
            !data.is_empty(),
            reply.code().as_byte(),
            &data,
        )?;
        Ok((bytes, Some(next_session)))
    }

    #[cfg(feature = "secure-channel")]
    fn encode_reply_with_scb(&self, sqn: u8, scb: Scb, reply: &Reply) -> Result<Vec<u8>, Error> {
        let addr = Address::reply(self.address)?;
        // OSDP v2.2 Annex D.1.3 mandates CRC-16 on SCS_12/SCS_14 handshake replies.
        let ctrl = ControlByte::new(Sqn::new(sqn)?, CtrlFlags::USE_CRC | CtrlFlags::HAS_SCB);
        let data = reply.encode_data()?;
        PacketBuilder {
            addr,
            ctrl,
            scb: Some(scb),
            code: reply.code().as_byte(),
            data,
        }
        .encode()
    }

    #[cfg(feature = "secure-channel")]
    fn handle_secure_handshake(
        &mut self,
        sqn: u8,
        scb: Option<&Scb>,
        code: CommandCode,
        data: &[u8],
        rng: Option<&mut dyn SecureRandom>,
    ) -> Result<Option<Vec<u8>>, Error> {
        match (scb.map(|scb| scb.ty), code) {
            (Some(ScsType::Scs11), CommandCode::Chlng) => {
                let Some(config) = self.secure_config else {
                    return Err(Error::BadSecurityBlock(ScsType::Scs11.as_byte()));
                };
                let key_selection = PdSecureKey::from_scb_data(code, &scb.unwrap().data)?;
                let Some(mut scbk) = self.secure_keys.secure_key_for(key_selection) else {
                    return Err(Error::SecureSession(
                        crate::error::SecureSessionError::KeyUnavailable,
                    ));
                };
                let Some(rng) = rng else {
                    scbk.zeroize();
                    return Err(Error::Io("secure-channel random unavailable"));
                };
                let mut rnd_b = [0u8; 8];
                if let Err(err) = rng.fill_secure_random(&mut rnd_b) {
                    scbk.zeroize();
                    return Err(err);
                }
                let chlng = match Chlng::decode(data) {
                    Ok(chlng) => chlng,
                    Err(err) => {
                        scbk.zeroize();
                        rnd_b.zeroize();
                        return Err(err);
                    }
                };
                let disconnected = Session::new(scbk);
                scbk.zeroize();
                let challenged = disconnected.receive_challenge(chlng.rnd_a, config.cuid, rnd_b);
                rnd_b.zeroize();
                let ccrypt = challenged.ccrypt();
                let bytes = self.encode_reply_with_scb(
                    sqn,
                    Scb::new(ScsType::Scs12, key_selection.as_scb_data()),
                    &Reply::CCrypt(ccrypt),
                )?;
                self.clear_reply_cache();
                self.secure_state = Some(PdSecureState::Challenged {
                    session: challenged,
                    key: key_selection,
                });
                Ok(Some(bytes))
            }
            (Some(ScsType::Scs13), CommandCode::SCrypt) => {
                if self.secure_config.is_none() {
                    return Err(Error::BadSecurityBlock(ScsType::Scs13.as_byte()));
                }
                let key_selection = PdSecureKey::from_scb_data(code, &scb.unwrap().data)?;
                let scrypt = SCrypt::decode(data)?;
                let challenged = match self.secure_state.take() {
                    Some(PdSecureState::Challenged { session, key }) if key == key_selection => {
                        session
                    }
                    Some(PdSecureState::Challenged { session, .. }) => {
                        drop(session);
                        self.clear_reply_cache();
                        return Err(Error::SecureSession(
                            crate::error::SecureSessionError::BadCryptogram,
                        ));
                    }
                    other => {
                        self.secure_state = other;
                        return Err(Error::SecureSession(
                            crate::error::SecureSessionError::BadTransition,
                        ));
                    }
                };
                match challenged.receive_scrypt(&scrypt) {
                    Ok((secure, rmac_i)) => {
                        let bytes = self.encode_reply_with_scb(
                            sqn,
                            // OSDP v2.2 Annex D.1.3.4 defines SCS_14
                            // SEC_BLK_DATA[0] as a status byte, not the
                            // SCS_11/SCS_13 key selector: 0x01 means success.
                            Scb::new(ScsType::Scs14, SCS14_STATUS_SUCCESS),
                            &Reply::RMacI(rmac_i),
                        )?;
                        self.secure_state = Some(PdSecureState::Secure(secure));
                        Ok(Some(bytes))
                    }
                    Err((session, _err)) => {
                        drop(session);
                        self.secure_state = None;
                        self.clear_reply_cache();
                        // OSDP v2.2 Annex D.1.3.4 permits NAK code 0x05 as
                        // the failure response when the Server Cryptogram in
                        // SCS_13 is not accepted.
                        let bytes = self.encode_reply(
                            sqn,
                            &Reply::Nak(Nak::simple(NakErrorCode::SecurityBlockTypeNotSupported)),
                        )?;
                        Ok(Some(bytes))
                    }
                }
            }
            _ => Ok(None),
        }
    }

    #[cfg(feature = "secure-channel")]
    fn is_secure_session_established(&self) -> bool {
        matches!(self.secure_state, Some(PdSecureState::Secure(_)))
    }

    #[cfg(feature = "secure-channel")]
    fn unseal_secure_command(&mut self, raw: &[u8]) -> Result<Vec<u8>, Error> {
        let state = match self.secure_state.take() {
            Some(PdSecureState::Secure(session)) => session,
            other => {
                self.secure_state = other;
                return Err(Error::SecureSession(
                    crate::error::SecureSessionError::NotSecure,
                ));
            }
        };
        let (parsed, _) = ParsedPacket::parse(raw)?;
        // OSDP v2.2 Annex D.6.1 unwrap requires the receiver to validate the
        // secure-message MAC before consuming DATA, then decrypt SCS_17 DATA.
        // On failure, Annex D.1.2 treats synchronization as lost; drop the
        // session and clear cached replies so the PD requires a fresh SCS-CS.
        match frame::unseal(state, &parsed, raw) {
            Ok((session, plaintext)) => {
                self.secure_state = Some(PdSecureState::Secure(session));
                self.last_secure_activity_ms = self.clock.now_ms();
                Ok(plaintext)
            }
            Err(err) => {
                drop(err.session);
                self.secure_state = None;
                self.clear_reply_cache();
                Err(err.error)
            }
        }
    }

    #[cfg(feature = "secure-channel")]
    fn reject_secure_duplicate(&mut self, scb: Option<&Scb>, raw: &[u8]) -> Result<(), Error> {
        match scb.map(|scb| scb.ty) {
            Some(ScsType::Scs15 | ScsType::Scs17) => {}
            _ => {
                return Err(Error::SecureSession(
                    crate::error::SecureSessionError::NotSecure,
                ));
            }
        }

        let state = match self.secure_state.take() {
            Some(PdSecureState::Secure(session)) => session,
            other => {
                self.secure_state = other;
                return Err(Error::SecureSession(
                    crate::error::SecureSessionError::NotSecure,
                ));
            }
        };
        let (parsed, _) = ParsedPacket::parse(raw)?;
        // OSDP v2.2 §5.7/Table 2 permits a duplicate SQN to replay the prior
        // reply, but after SCS-CS Annex D.1.4/D.1.5 require secure messages
        // with MACs. Only an exact replay of the last accepted secure frame can
        // reuse the cached reply without advancing the MAC chain. Any other
        // duplicate must authenticate before rejection; invalid MACs reset per
        // Annex D.1.2.
        match frame::unseal(state, &parsed, raw) {
            Ok((session, _plaintext)) => {
                drop(session.reset());
                self.secure_state = None;
                self.clear_reply_cache();
                Ok(())
            }
            Err(err) => {
                drop(err.session);
                self.secure_state = None;
                self.clear_reply_cache();
                Err(err.error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::MockClock;
    use crate::command::Command;
    use crate::reply::{Ack, Reply};
    use crate::transport::VecTransport;

    #[cfg(feature = "secure-channel")]
    use crate::command::{ComSet, Id, KeySet, SCrypt};
    #[cfg(feature = "secure-channel")]
    use crate::reply::{CCrypt, Nak, NakErrorCode, PdId, RMacI, ReplyCode};
    #[cfg(feature = "secure-channel")]
    use crate::secure::frame::{Direction, seal, unseal};
    #[cfg(feature = "secure-channel")]
    use crate::secure::{Disconnected, SCBK_D, Secure, SecureRandom, Session};
    #[cfg(feature = "secure-channel")]
    use alloc::rc::Rc;
    #[cfg(feature = "secure-channel")]
    use core::cell::{Cell, RefCell};

    #[cfg(feature = "secure-channel")]
    const TEST_SCBK: [u8; 16] = [0xA5; 16];
    #[cfg(feature = "secure-channel")]
    const TEST_RND_B: [u8; 8] = [0xB2; 8];

    #[cfg(feature = "secure-channel")]
    struct FixedRandom([u8; 8]);

    #[cfg(feature = "secure-channel")]
    impl SecureRandom for FixedRandom {
        fn fill_secure_random(&mut self, out: &mut [u8]) -> crate::error::Result<()> {
            assert_eq!(out.len(), self.0.len());
            out.copy_from_slice(&self.0);
            Ok(())
        }
    }

    #[cfg(feature = "secure-channel")]
    fn poll_once_with_test_rng<T: Transport, C: Clock, H: PdHandler, K: PdSecureKeyProvider>(
        pd: &mut Pd<T, C, H, K>,
    ) -> Result<bool, Error> {
        let mut rng = FixedRandom(TEST_RND_B);
        pd.poll_once_with_rng(&mut rng)
    }

    #[cfg(feature = "secure-channel")]
    #[derive(Clone)]
    struct FixedPdKeys {
        scbk: Option<[u8; 16]>,
        scbk_d: Option<[u8; 16]>,
    }

    #[cfg(feature = "secure-channel")]
    impl FixedPdKeys {
        fn both() -> Self {
            Self {
                scbk: Some(TEST_SCBK),
                scbk_d: Some(SCBK_D),
            }
        }

        fn scbk_only() -> Self {
            Self {
                scbk: Some(TEST_SCBK),
                scbk_d: None,
            }
        }

        fn scbk_d_only() -> Self {
            Self {
                scbk: None,
                scbk_d: Some(SCBK_D),
            }
        }

        fn none() -> Self {
            Self {
                scbk: None,
                scbk_d: None,
            }
        }
    }

    #[cfg(feature = "secure-channel")]
    impl PdSecureKeyProvider for FixedPdKeys {
        fn secure_key_for(&mut self, selection: PdSecureKey) -> Option<[u8; 16]> {
            match selection {
                PdSecureKey::Scbk => self.scbk,
                PdSecureKey::ScbkD => self.scbk_d,
            }
        }
    }

    struct AlwaysAck;
    impl PdHandler for AlwaysAck {
        fn on_command(&mut self, _command: &Command) -> Reply {
            Reply::Ack(Ack)
        }
    }

    #[test]
    fn dispatches_poll_to_ack() {
        let clock = MockClock::new();
        let mut transport = VecTransport::new();
        // Encode a POLL ourselves and feed it to the PD's incoming queue.
        let bytes = PacketBuilder::plain(
            Address::pd(0x05).unwrap(),
            ControlByte::new(Sqn::new(1).unwrap(), CtrlFlags::USE_CRC),
            CommandCode::Poll.as_byte(),
            Vec::new(),
        )
        .encode()
        .unwrap();
        transport.feed(&bytes);
        let mut pd = Pd::new(transport, clock, 0x05, AlwaysAck);
        assert!(pd.poll_once().unwrap());
        let reply_bytes: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed, _) = ParsedPacket::parse(&reply_bytes).unwrap();
        assert_eq!(parsed.code, 0x40);
        assert!(parsed.addr.is_reply());
    }

    #[cfg(feature = "secure-channel")]
    fn secure_config() -> PdSecureConfig {
        PdSecureConfig { cuid: [0xC1; 8] }
    }

    #[cfg(feature = "secure-channel")]
    fn secure_command_packet(sqn: u8, scs: ScsType, command: &Command) -> Result<Vec<u8>, Error> {
        secure_command_packet_with_key(sqn, scs, PdSecureKey::Scbk, command)
    }

    #[cfg(feature = "secure-channel")]
    fn secure_command_packet_with_key(
        sqn: u8,
        scs: ScsType,
        key: PdSecureKey,
        command: &Command,
    ) -> Result<Vec<u8>, Error> {
        PacketBuilder {
            addr: Address::pd(0x05)?,
            ctrl: ControlByte::new(Sqn::new(sqn)?, CtrlFlags::USE_CRC | CtrlFlags::HAS_SCB),
            scb: Some(Scb::new(scs, key.as_scb_data())),
            code: command.code().as_byte(),
            data: command.encode_data()?,
        }
        .encode()
    }

    #[cfg(feature = "secure-channel")]
    fn secure_pd_with_acu<H: PdHandler>(
        handler: H,
    ) -> (Pd<VecTransport, MockClock, H, FixedPdKeys>, Session<Secure>) {
        secure_pd_with_acu_key(handler, FixedPdKeys::both(), PdSecureKey::Scbk, TEST_SCBK)
    }

    #[cfg(feature = "secure-channel")]
    fn secure_pd_with_acu_key<H: PdHandler, K: PdSecureKeyProvider>(
        handler: H,
        keys: K,
        key: PdSecureKey,
        scbk: [u8; 16],
    ) -> (Pd<VecTransport, MockClock, H, K>, Session<Secure>) {
        let config = secure_config();
        let rnd_a = [0xA1; 8];
        let acu = Session::<Disconnected>::new(scbk).challenge(rnd_a);
        let mut transport = VecTransport::new();
        transport.feed(
            &secure_command_packet_with_key(
                1,
                ScsType::Scs11,
                key,
                &Command::Chlng(Chlng::new(rnd_a)),
            )
            .unwrap(),
        );
        let mut pd =
            Pd::new(transport, MockClock::new(), 0x05, handler).with_secure_channel(config, keys);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let ccrypt_reply: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_ccrypt, _) = ParsedPacket::parse(&ccrypt_reply).unwrap();
        let ccrypt = CCrypt::decode(parsed_ccrypt.data).unwrap();
        let acu = acu.receive_ccrypt(&ccrypt).unwrap();

        let scrypt_packet = secure_command_packet_with_key(
            2,
            ScsType::Scs13,
            key,
            &Command::SCrypt(SCrypt::new(acu.server_cryptogram())),
        )
        .unwrap();
        pd.transport().feed(&scrypt_packet);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        pd.transport().outgoing.clear();
        let rmac_i = acu.initial_rmac();
        let acu = acu.confirm_rmac_i(&rmac_i).unwrap();
        (pd, acu)
    }

    #[cfg(feature = "secure-channel")]
    struct RecordingHandler {
        called: Rc<Cell<bool>>,
    }

    #[cfg(feature = "secure-channel")]
    impl PdHandler for RecordingHandler {
        fn on_command(&mut self, _command: &Command) -> Reply {
            self.called.set(true);
            Reply::Ack(Ack)
        }
    }

    #[cfg(feature = "secure-channel")]
    #[derive(Debug, Default)]
    struct InstallModeState {
        install_mode: bool,
        scbk: Option<[u8; 16]>,
    }

    #[cfg(feature = "secure-channel")]
    #[derive(Clone)]
    struct InstallModeHandler {
        state: Rc<RefCell<InstallModeState>>,
    }

    #[cfg(feature = "secure-channel")]
    impl InstallModeHandler {
        fn new(state: Rc<RefCell<InstallModeState>>) -> Self {
            state.borrow_mut().install_mode = true;
            Self { state }
        }
    }

    #[cfg(feature = "secure-channel")]
    impl PdHandler for InstallModeHandler {
        fn on_command(&mut self, command: &Command) -> Reply {
            // OSDP v2.2 Annex D.2.1 permits KEYSET while the connection is
            // secure or while a device is in a special installation setup
            // mode, and says devices should exit that setup mode after a
            // successful KEYSET. This test handler models that policy and
            // keeps install mode limited to the setup commands exercised here.
            if self.state.borrow().install_mode
                && !matches!(
                    command,
                    Command::Id(_) | Command::ComSet(_) | Command::KeySet(_)
                )
            {
                return Reply::Nak(Nak::simple(NakErrorCode::UnableToProcessCommandRecord));
            }

            match command {
                Command::Id(_) => Reply::PdId(PdId {
                    vendor_oui: [0x00, 0x06, 0x8E],
                    model: 0x12,
                    version: 0x34,
                    serial: 0xCAFE_BABE,
                    firmware: [1, 2, 3],
                }),
                Command::ComSet(_) => Reply::Ack(Ack),
                Command::KeySet(keyset) if keyset.key_type == 0x01 && keyset.key.len() == 16 => {
                    let mut scbk = [0u8; 16];
                    scbk.copy_from_slice(&keyset.key);
                    let mut state = self.state.borrow_mut();
                    state.scbk = Some(scbk);
                    state.install_mode = false;
                    Reply::Ack(Ack)
                }
                Command::KeySet(_) => {
                    Reply::Nak(Nak::simple(NakErrorCode::UnableToProcessCommandRecord))
                }
                _ => Reply::Ack(Ack),
            }
        }
    }

    #[cfg(feature = "secure-channel")]
    #[derive(Clone)]
    struct InstallModeKeys {
        state: Rc<RefCell<InstallModeState>>,
    }

    #[cfg(feature = "secure-channel")]
    impl PdSecureKeyProvider for InstallModeKeys {
        fn secure_key_for(&mut self, selection: PdSecureKey) -> Option<[u8; 16]> {
            let state = self.state.borrow();
            match selection {
                PdSecureKey::Scbk => state.scbk,
                PdSecureKey::ScbkD if state.install_mode => Some(SCBK_D),
                PdSecureKey::ScbkD => None,
            }
        }
    }

    #[cfg(feature = "secure-channel")]
    fn exchange_secure_command<H: PdHandler, K: PdSecureKeyProvider>(
        pd: &mut Pd<VecTransport, MockClock, H, K>,
        mut acu: Session<Secure>,
        sqn: u8,
        command: &Command,
    ) -> (Session<Secure>, Reply) {
        let data = command.encode_data().unwrap();
        let bytes = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(sqn).unwrap(),
            Direction::AcuToPd,
            !data.is_empty(),
            command.code().as_byte(),
            &data,
        )
        .unwrap();
        pd.transport().feed(&bytes);
        assert!(poll_once_with_test_rng(pd).unwrap());

        let reply_bytes: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_reply, _) = ParsedPacket::parse(&reply_bytes).unwrap();
        let (acu, plaintext) = unseal(acu, &parsed_reply, &reply_bytes).unwrap();
        let reply =
            Reply::decode(ReplyCode::from_byte(parsed_reply.code).unwrap(), &plaintext).unwrap();
        (acu, reply)
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_challenge_replies_with_ccrypt() {
        let config = secure_config();
        let rnd_a = [0xA1; 8];
        let bytes =
            secure_command_packet(1, ScsType::Scs11, &Command::Chlng(Chlng::new(rnd_a))).unwrap();
        let mut transport = VecTransport::new();
        transport.feed(&bytes);
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, AlwaysAck)
            .with_secure_channel(config, FixedPdKeys::scbk_only());

        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let reply_bytes: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed, _) = ParsedPacket::parse(&reply_bytes).unwrap();
        assert_eq!(parsed.scb.unwrap().ty, ScsType::Scs12);
        assert_eq!(parsed.scb.unwrap().data, &[1]);
        assert_eq!(parsed.code, 0x76);

        let ccrypt = CCrypt::decode(parsed.data).unwrap();
        let expected = Session::<Disconnected>::new(TEST_SCBK)
            .receive_challenge(rnd_a, config.cuid, TEST_RND_B)
            .ccrypt();
        assert_eq!(ccrypt, expected);
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_challenge_can_select_default_scbk() {
        let config = secure_config();
        let rnd_a = [0xA1; 8];
        let bytes = secure_command_packet_with_key(
            1,
            ScsType::Scs11,
            PdSecureKey::ScbkD,
            &Command::Chlng(Chlng::new(rnd_a)),
        )
        .unwrap();
        let mut transport = VecTransport::new();
        transport.feed(&bytes);
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, AlwaysAck)
            .with_secure_channel(config, FixedPdKeys::scbk_d_only());

        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let reply_bytes: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed, _) = ParsedPacket::parse(&reply_bytes).unwrap();
        assert_eq!(parsed.scb.unwrap().ty, ScsType::Scs12);
        assert_eq!(parsed.scb.unwrap().data, &[0]);

        let ccrypt = CCrypt::decode(parsed.data).unwrap();
        let expected = Session::<Disconnected>::new(SCBK_D)
            .receive_challenge(rnd_a, config.cuid, TEST_RND_B)
            .ccrypt();
        assert_eq!(ccrypt, expected);
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_challenge_fails_when_provider_has_no_key() {
        let config = secure_config();
        let bytes =
            secure_command_packet(1, ScsType::Scs11, &Command::Chlng(Chlng::new([0xA1; 8])))
                .unwrap();
        let mut transport = VecTransport::new();
        transport.feed(&bytes);
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, AlwaysAck)
            .with_secure_channel(config, FixedPdKeys::none());

        let err = poll_once_with_test_rng(&mut pd).unwrap_err();

        assert!(matches!(
            err,
            Error::SecureSession(crate::error::SecureSessionError::KeyUnavailable)
        ));
        assert!(pd.transport().outgoing.is_empty());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_challenge_rejects_invalid_key_selector() {
        let config = secure_config();
        let bytes = PacketBuilder {
            addr: Address::pd(0x05).unwrap(),
            ctrl: ControlByte::new(
                Sqn::new(1).unwrap(),
                CtrlFlags::USE_CRC | CtrlFlags::HAS_SCB,
            ),
            scb: Some(Scb::new(ScsType::Scs11, [2])),
            code: CommandCode::Chlng.as_byte(),
            data: Chlng::new([0xA1; 8]).encode().unwrap(),
        }
        .encode()
        .unwrap();
        let mut transport = VecTransport::new();
        transport.feed(&bytes);
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, AlwaysAck)
            .with_secure_channel(config, FixedPdKeys::both());

        let err = poll_once_with_test_rng(&mut pd).unwrap_err();

        assert!(matches!(err, Error::MalformedPayload { code: 0x76, .. }));
        assert!(pd.transport().outgoing.is_empty());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_scrypt_replies_with_rmac_i() {
        struct FaultTransport {
            inner: VecTransport,
            fail_write: bool,
        }
        impl Transport for FaultTransport {
            fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
                self.inner.read(buf)
            }
            fn write_all(&mut self, bytes: &[u8]) -> Result<(), Error> {
                // Model an ambiguous write: bytes may have reached the peer.
                self.inner.write_all(bytes)?;
                if core::mem::take(&mut self.fail_write) {
                    return Err(Error::Io("injected write failure"));
                }
                Ok(())
            }
        }

        let config = secure_config();
        let rnd_a = [0xA1; 8];
        let acu = Session::<Disconnected>::new(TEST_SCBK).challenge(rnd_a);

        let chlng =
            secure_command_packet(1, ScsType::Scs11, &Command::Chlng(Chlng::new(rnd_a))).unwrap();
        let mut transport = FaultTransport {
            inner: VecTransport::new(),
            fail_write: false,
        };
        transport.inner.feed(&chlng);
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, AlwaysAck)
            .with_secure_channel(config, FixedPdKeys::scbk_only());
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let ccrypt_reply = pd.transport().inner.take_outgoing();
        let (parsed_ccrypt, _) = ParsedPacket::parse(&ccrypt_reply).unwrap();
        let ccrypt = CCrypt::decode(parsed_ccrypt.data).unwrap();
        let acu = acu.receive_ccrypt(&ccrypt).unwrap();

        let scrypt = SCrypt::new(acu.server_cryptogram());
        let scrypt_packet =
            secure_command_packet(2, ScsType::Scs13, &Command::SCrypt(scrypt)).unwrap();
        pd.transport().fail_write = true;
        pd.transport().inner.feed(&scrypt_packet);
        assert!(matches!(
            poll_once_with_test_rng(&mut pd),
            Err(Error::Io(_))
        ));
        let failed_reply = pd.transport().inner.take_outgoing();

        // Retrying SCRYPT must recover the original RMAC_I, not consume the
        // challenged state again or report a bad transition.
        pd.transport().inner.feed(&scrypt_packet);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());

        let rmac_reply = pd.transport().inner.take_outgoing();
        assert_eq!(rmac_reply, failed_reply);
        let (parsed_rmac, _) = ParsedPacket::parse(&rmac_reply).unwrap();
        assert_eq!(parsed_rmac.scb.unwrap().ty, ScsType::Scs14);
        assert_eq!(parsed_rmac.scb.unwrap().data, &[1]);
        assert_eq!(parsed_rmac.code, 0x78);

        let rmac = RMacI::decode(parsed_rmac.data).unwrap();
        assert_eq!(rmac.r_mac_i, acu.initial_rmac());
        assert!(pd.is_secure());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_reply_write_errors_preserve_completed_commands() {
        struct FaultTransport {
            inner: VecTransport,
            fail_write: bool,
            deliver_on_error: bool,
        }
        impl Transport for FaultTransport {
            fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
                self.inner.read(buf)
            }
            fn write_all(&mut self, bytes: &[u8]) -> Result<(), Error> {
                let fail = core::mem::take(&mut self.fail_write);
                if !fail || self.deliver_on_error {
                    self.inner.write_all(bytes)?;
                }
                if fail {
                    return Err(Error::Io("injected write failure"));
                }
                Ok(())
            }
        }
        struct CountingHandler(Rc<Cell<u32>>);
        impl PdHandler for CountingHandler {
            fn on_command(&mut self, _command: &Command) -> Reply {
                let count = self.0.get() + 1;
                self.0.set(count);
                Reply::PdId(PdId {
                    vendor_oui: [0x00, 0x06, 0x8E],
                    model: 0x12,
                    version: 0x34,
                    serial: count,
                    firmware: [1, 2, 3],
                })
            }
        }

        // Lost reply, delivered-but-unacknowledged reply, and a reply the ACU
        // received despite the PD's local error must all leave one committed action.
        for (deliver_on_error, retry) in [(false, true), (true, true), (true, false)] {
            let calls = Rc::new(Cell::new(0));
            let mut pd = Pd::new(
                FaultTransport {
                    inner: VecTransport::new(),
                    fail_write: false,
                    deliver_on_error,
                },
                MockClock::new(),
                0x05,
                CountingHandler(calls.clone()),
            )
            .with_secure_channel(secure_config(), FixedPdKeys::scbk_only());
            let acu = Session::<Disconnected>::new(TEST_SCBK).challenge([0xA1; 8]);
            let challenge =
                secure_command_packet(1, ScsType::Scs11, &Command::Chlng(Chlng::new([0xA1; 8])))
                    .unwrap();
            pd.transport().inner.feed(&challenge);
            assert!(poll_once_with_test_rng(&mut pd).unwrap());
            let bytes = pd.transport().inner.take_outgoing();
            let (parsed, _) = ParsedPacket::parse(&bytes).unwrap();
            let acu = acu
                .receive_ccrypt(&CCrypt::decode(parsed.data).unwrap())
                .unwrap();
            let scrypt = secure_command_packet(
                2,
                ScsType::Scs13,
                &Command::SCrypt(SCrypt::new(acu.server_cryptogram())),
            )
            .unwrap();
            pd.transport().inner.feed(&scrypt);
            assert!(pd.poll_once().unwrap());
            let bytes = pd.transport().inner.take_outgoing();
            let (parsed, _) = ParsedPacket::parse(&bytes).unwrap();
            let mut acu = acu
                .confirm_rmac_i(&RMacI::decode(parsed.data).unwrap().r_mac_i)
                .unwrap();

            // Use encrypted requests and replies, then verify both the recovered
            // response and a subsequent command across the SQN wraparound.
            for (sqn, expected_count) in [(3, 1), (1, 2)] {
                let request = seal(
                    &mut acu,
                    Address::pd(0x05).unwrap(),
                    Sqn::new(sqn).unwrap(),
                    Direction::AcuToPd,
                    true,
                    CommandCode::Id.as_byte(),
                    &Id::standard().encode().unwrap(),
                )
                .unwrap();
                pd.transport().inner.feed(&request);
                pd.transport().fail_write = expected_count == 1;
                let result = pd.poll_once();
                if expected_count == 1 {
                    assert!(matches!(result, Err(Error::Io(_))));
                } else {
                    assert!(result.unwrap());
                }
                let mut bytes = pd.transport().inner.take_outgoing();
                if expected_count == 1 && retry {
                    pd.transport().inner.feed(&request);
                    assert!(pd.poll_once().unwrap());
                    let repeated = pd.transport().inner.take_outgoing();
                    if deliver_on_error {
                        assert_eq!(repeated, bytes);
                    }
                    bytes = repeated;
                }
                assert_eq!(calls.get(), expected_count);
                let (parsed, _) = ParsedPacket::parse(&bytes).unwrap();
                let (next_acu, plaintext) = unseal(acu, &parsed, &bytes).unwrap();
                assert_eq!(PdId::decode(&plaintext).unwrap().serial, expected_count);
                acu = next_acu;
                assert!(pd.is_secure());
            }
        }
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_scrypt_with_scbk_d_replies_with_scs14_success_status() {
        let config = secure_config();
        let rnd_a = [0xA1; 8];
        let acu = Session::<Disconnected>::new(SCBK_D).challenge(rnd_a);

        let chlng = secure_command_packet_with_key(
            1,
            ScsType::Scs11,
            PdSecureKey::ScbkD,
            &Command::Chlng(Chlng::new(rnd_a)),
        )
        .unwrap();
        let mut transport = VecTransport::new();
        transport.feed(&chlng);
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, AlwaysAck)
            .with_secure_channel(config, FixedPdKeys::scbk_d_only());
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let ccrypt_reply: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_ccrypt, _) = ParsedPacket::parse(&ccrypt_reply).unwrap();
        assert_eq!(parsed_ccrypt.scb.unwrap().data, &[0]);
        let ccrypt = CCrypt::decode(parsed_ccrypt.data).unwrap();
        let acu = acu.receive_ccrypt(&ccrypt).unwrap();

        let scrypt = secure_command_packet_with_key(
            2,
            ScsType::Scs13,
            PdSecureKey::ScbkD,
            &Command::SCrypt(SCrypt::new(acu.server_cryptogram())),
        )
        .unwrap();
        pd.transport().feed(&scrypt);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());

        let rmac_reply: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_rmac, _) = ParsedPacket::parse(&rmac_reply).unwrap();
        assert_eq!(parsed_rmac.scb.unwrap().ty, ScsType::Scs14);
        assert_eq!(parsed_rmac.scb.unwrap().data, &[1]);
        let rmac = RMacI::decode(parsed_rmac.data).unwrap();
        assert_eq!(rmac.r_mac_i, acu.initial_rmac());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn bad_scrypt_replies_with_scs14_failure_status() {
        let config = secure_config();
        let rnd_a = [0xA1; 8];

        let chlng =
            secure_command_packet(1, ScsType::Scs11, &Command::Chlng(Chlng::new(rnd_a))).unwrap();
        let mut transport = VecTransport::new();
        transport.feed(&chlng);
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, AlwaysAck)
            .with_secure_channel(config, FixedPdKeys::scbk_only());
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        pd.transport().outgoing.clear();

        let bad_scrypt =
            secure_command_packet(2, ScsType::Scs13, &Command::SCrypt(SCrypt::new([0x55; 16])))
                .unwrap();
        pd.transport().feed(&bad_scrypt);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());

        let failure_reply: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_failure, _) = ParsedPacket::parse(&failure_reply).unwrap();
        assert!(parsed_failure.scb.is_none());
        assert_eq!(parsed_failure.code, ReplyCode::Nak.as_byte());
        let nak = Nak::decode(parsed_failure.data).unwrap();
        assert_eq!(nak.error, NakErrorCode::SecurityBlockTypeNotSupported);
        assert!(!pd.is_secure_session_established());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_handshake_bypasses_pdhandler() {
        struct PanicHandler;
        impl PdHandler for PanicHandler {
            fn on_command(&mut self, _command: &Command) -> Reply {
                panic!("secure handshake must not reach PdHandler")
            }
        }

        let config = secure_config();
        let bytes =
            secure_command_packet(1, ScsType::Scs11, &Command::Chlng(Chlng::new([0xA1; 8])))
                .unwrap();
        let mut transport = VecTransport::new();
        transport.feed(&bytes);
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, PanicHandler)
            .with_secure_channel(config, FixedPdKeys::both());

        assert!(poll_once_with_test_rng(&mut pd).unwrap());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_challenge_requires_supplied_rng() {
        let config = secure_config();
        let bytes =
            secure_command_packet(1, ScsType::Scs11, &Command::Chlng(Chlng::new([0xA1; 8])))
                .unwrap();
        let mut transport = VecTransport::new();
        transport.feed(&bytes);
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, AlwaysAck)
            .with_secure_channel(config, FixedPdKeys::both());

        let err = pd.poll_once().unwrap_err();
        assert!(matches!(
            err,
            Error::Io("secure-channel random unavailable")
        ));
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_encrypted_command_is_unsealed_before_dispatch() {
        struct ExpectId;
        impl PdHandler for ExpectId {
            fn on_command(&mut self, command: &Command) -> Reply {
                assert!(matches!(command, Command::Id(Id { reserved: 0 })));
                Reply::Ack(Ack)
            }
        }

        let config = secure_config();
        let rnd_a = [0xA1; 8];
        let acu = Session::<Disconnected>::new(TEST_SCBK).challenge(rnd_a);
        let mut transport = VecTransport::new();
        transport.feed(
            &secure_command_packet(1, ScsType::Scs11, &Command::Chlng(Chlng::new(rnd_a))).unwrap(),
        );
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, ExpectId)
            .with_secure_channel(config, FixedPdKeys::scbk_only());
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let ccrypt_reply: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_ccrypt, _) = ParsedPacket::parse(&ccrypt_reply).unwrap();
        let ccrypt = CCrypt::decode(parsed_ccrypt.data).unwrap();
        let acu = acu.receive_ccrypt(&ccrypt).unwrap();

        let scrypt_packet = secure_command_packet(
            2,
            ScsType::Scs13,
            &Command::SCrypt(SCrypt::new(acu.server_cryptogram())),
        )
        .unwrap();
        pd.transport().feed(&scrypt_packet);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        pd.transport().outgoing.clear();
        let rmac_i = acu.initial_rmac();
        let mut acu = acu.confirm_rmac_i(&rmac_i).unwrap();

        let secure_id = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(3).unwrap(),
            Direction::AcuToPd,
            true,
            CommandCode::Id.as_byte(),
            &Id::standard().encode().unwrap(),
        )
        .unwrap();
        pd.transport().feed(&secure_id);

        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let reply_bytes: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_reply, _) = ParsedPacket::parse(&reply_bytes).unwrap();
        assert_eq!(parsed_reply.scb.unwrap().ty, ScsType::Scs16);
        let (_acu, plaintext) = unseal(acu, &parsed_reply, &reply_bytes).unwrap();
        assert!(plaintext.is_empty());
        let reply =
            Reply::decode(ReplyCode::from_byte(parsed_reply.code).unwrap(), &plaintext).unwrap();
        assert!(matches!(reply, Reply::Ack(_)));
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_duplicate_exact_frame_replays_cached_reply_without_dispatch() {
        struct CountHandler(Rc<Cell<u32>>);
        impl PdHandler for CountHandler {
            fn on_command(&mut self, _command: &Command) -> Reply {
                self.0.set(self.0.get() + 1);
                Reply::Ack(Ack)
            }
        }

        let calls = Rc::new(Cell::new(0));
        let (mut pd, mut acu) = secure_pd_with_acu(CountHandler(calls.clone()));
        let secure_poll = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(3).unwrap(),
            Direction::AcuToPd,
            false,
            CommandCode::Poll.as_byte(),
            &[],
        )
        .unwrap();

        pd.transport().feed(&secure_poll);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let first_reply: Vec<u8> = pd.transport().outgoing.drain(..).collect();

        pd.transport().feed(&secure_poll);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let replayed_reply: Vec<u8> = pd.transport().outgoing.drain(..).collect();

        assert_eq!(calls.get(), 1);
        assert_eq!(replayed_reply, first_reply);
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_duplicate_plaintext_is_rejected_without_replay() {
        struct CountHandler(Rc<Cell<u32>>);
        impl PdHandler for CountHandler {
            fn on_command(&mut self, _command: &Command) -> Reply {
                self.0.set(self.0.get() + 1);
                Reply::Ack(Ack)
            }
        }

        let calls = Rc::new(Cell::new(0));
        let (mut pd, mut acu) = secure_pd_with_acu(CountHandler(calls.clone()));
        let secure_poll = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(3).unwrap(),
            Direction::AcuToPd,
            false,
            CommandCode::Poll.as_byte(),
            &[],
        )
        .unwrap();
        pd.transport().feed(&secure_poll);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        pd.transport().outgoing.clear();

        let plaintext_duplicate = PacketBuilder::plain(
            Address::pd(0x05).unwrap(),
            ControlByte::new(Sqn::new(3).unwrap(), CtrlFlags::USE_CRC),
            CommandCode::Poll.as_byte(),
            Vec::new(),
        )
        .encode()
        .unwrap();
        pd.transport().feed(&plaintext_duplicate);
        let err = poll_once_with_test_rng(&mut pd).unwrap_err();

        assert!(matches!(
            err,
            Error::SecureSession(crate::error::SecureSessionError::NotSecure)
        ));
        assert_eq!(calls.get(), 1);
        assert!(pd.transport().outgoing.is_empty());
        assert!(pd.is_secure_session_established());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_duplicate_bad_mac_resets_without_replay() {
        struct CountHandler(Rc<Cell<u32>>);
        impl PdHandler for CountHandler {
            fn on_command(&mut self, _command: &Command) -> Reply {
                self.0.set(self.0.get() + 1);
                Reply::Ack(Ack)
            }
        }

        let calls = Rc::new(Cell::new(0));
        let (mut pd, mut acu) = secure_pd_with_acu(CountHandler(calls.clone()));
        let secure_poll = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(3).unwrap(),
            Direction::AcuToPd,
            false,
            CommandCode::Poll.as_byte(),
            &[],
        )
        .unwrap();
        pd.transport().feed(&secure_poll);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        pd.transport().outgoing.clear();

        let bad_mac_duplicate = PacketBuilder {
            addr: Address::pd(0x05).unwrap(),
            ctrl: ControlByte::new(
                Sqn::new(3).unwrap(),
                CtrlFlags::USE_CRC | CtrlFlags::HAS_SCB,
            ),
            scb: Some(Scb::new(ScsType::Scs15, [])),
            code: CommandCode::Poll.as_byte(),
            data: Vec::new(),
        }
        .encode_with_mac(|_| [0; crate::packet::MAC_LEN])
        .unwrap();
        pd.transport().feed(&bad_mac_duplicate);
        let err = poll_once_with_test_rng(&mut pd).unwrap_err();

        assert!(matches!(
            err,
            Error::SecureSession(crate::error::SecureSessionError::BadCryptogram)
        ));
        assert_eq!(calls.get(), 1);
        assert!(pd.transport().outgoing.is_empty());
        assert!(!pd.is_secure_session_established());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_reply_data_is_encrypted_and_mac_protected() {
        struct IdReply;
        impl PdHandler for IdReply {
            fn on_command(&mut self, command: &Command) -> Reply {
                assert!(matches!(command, Command::Id(Id { reserved: 0 })));
                Reply::PdId(PdId {
                    vendor_oui: [0x00, 0x06, 0x8E],
                    model: 0x12,
                    version: 0x34,
                    serial: 0xCAFE_BABE,
                    firmware: [1, 2, 3],
                })
            }
        }

        let config = secure_config();
        let rnd_a = [0xA1; 8];
        let acu = Session::<Disconnected>::new(TEST_SCBK).challenge(rnd_a);
        let mut transport = VecTransport::new();
        transport.feed(
            &secure_command_packet(1, ScsType::Scs11, &Command::Chlng(Chlng::new(rnd_a))).unwrap(),
        );
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, IdReply)
            .with_secure_channel(config, FixedPdKeys::scbk_only());
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let ccrypt_reply: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_ccrypt, _) = ParsedPacket::parse(&ccrypt_reply).unwrap();
        let ccrypt = CCrypt::decode(parsed_ccrypt.data).unwrap();
        let acu = acu.receive_ccrypt(&ccrypt).unwrap();

        let scrypt_packet = secure_command_packet(
            2,
            ScsType::Scs13,
            &Command::SCrypt(SCrypt::new(acu.server_cryptogram())),
        )
        .unwrap();
        pd.transport().feed(&scrypt_packet);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        pd.transport().outgoing.clear();
        let rmac_i = acu.initial_rmac();
        let mut acu: Session<Secure> = acu.confirm_rmac_i(&rmac_i).unwrap();

        let secure_id = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(3).unwrap(),
            Direction::AcuToPd,
            true,
            CommandCode::Id.as_byte(),
            &Id::standard().encode().unwrap(),
        )
        .unwrap();
        pd.transport().feed(&secure_id);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());

        let reply_bytes: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_reply, _) = ParsedPacket::parse(&reply_bytes).unwrap();
        assert_eq!(parsed_reply.scb.unwrap().ty, ScsType::Scs18);
        let expected_plaintext = PdId {
            vendor_oui: [0x00, 0x06, 0x8E],
            model: 0x12,
            version: 0x34,
            serial: 0xCAFE_BABE,
            firmware: [1, 2, 3],
        }
        .encode()
        .unwrap();
        assert_ne!(parsed_reply.data, expected_plaintext.as_slice());

        let (acu, plaintext) = unseal(acu, &parsed_reply, &reply_bytes).unwrap();
        let reply =
            Reply::decode(ReplyCode::from_byte(parsed_reply.code).unwrap(), &plaintext).unwrap();
        assert!(matches!(
            reply,
            Reply::PdId(PdId {
                vendor_oui: [0x00, 0x06, 0x8E],
                serial: 0xCAFE_BABE,
                ..
            })
        ));
        let _ = acu;
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_session_expires_without_fresh_authenticated_commands() {
        for (configured_ms, timeout_ms, poll_idle_first) in [
            (None, 8_000u64, false),
            (None, 8_000, true),
            (Some(250), 250, true),
            (Some(12_000), 12_000, false),
        ] {
            let called = Rc::new(Cell::new(false));
            let (mut pd, mut acu) = secure_pd_with_acu(RecordingHandler {
                called: called.clone(),
            });
            if let Some(timeout) = configured_ms {
                pd.secure_timeout_ms = timeout;
            }
            let clock = pd.clock.clone();
            // A new authenticated command just before the timeout extends
            // the deadline. No polling is needed while waiting.
            clock.set(timeout_ms - 1);
            let request = seal(
                &mut acu,
                Address::pd(0x05).unwrap(),
                Sqn::new(3).unwrap(),
                Direction::AcuToPd,
                false,
                CommandCode::Poll.as_byte(),
                &[],
            )
            .unwrap();
            pd.transport().feed(&request);
            assert!(pd.poll_once().unwrap());
            assert!(called.replace(false));
            let reply = pd.transport().take_outgoing();
            let (parsed, _) = ParsedPacket::parse(&reply).unwrap();
            let (mut acu, _) = unseal(acu, &parsed, &reply).unwrap();

            // Neither unauthenticated traffic nor exact duplicate replays
            // prove fresh key ownership or extend the deadline.
            clock.set(timeout_ms + timeout_ms / 2);
            let plain = PacketBuilder::plain(
                Address::pd(0x05).unwrap(),
                ControlByte::new(Sqn::ZERO, CtrlFlags::USE_CRC),
                CommandCode::Poll.as_byte(),
                Vec::new(),
            )
            .encode()
            .unwrap();
            pd.transport().feed(&plain);
            assert!(pd.poll_once().is_err());
            clock.set(2 * timeout_ms - 2);
            pd.transport().feed(&request);
            assert!(pd.poll_once().unwrap());
            assert_eq!(pd.transport().take_outgoing(), reply);
            assert!(pd.is_secure());
            assert!(!called.get());

            // At the boundary, reject both cached retries and a previously
            // withheld command, whether or not an idle poll observed expiry.
            let delayed = seal(
                &mut acu,
                Address::pd(0x05).unwrap(),
                Sqn::ZERO,
                Direction::AcuToPd,
                false,
                CommandCode::Poll.as_byte(),
                &[],
            )
            .unwrap();
            clock.set(2 * timeout_ms - 1);
            if poll_idle_first {
                assert!(!pd.poll_once().unwrap());
                assert!(!pd.is_secure());
            }
            for stale in [request, delayed] {
                pd.transport().feed(&stale);
                assert!(pd.poll_once().is_err());
                assert!(!pd.is_secure());
                assert!(pd.transport().take_outgoing().is_empty());
                assert!(!called.get());
            }

            let challenge =
                secure_command_packet(0, ScsType::Scs11, &Command::Chlng(Chlng::new([0x99; 8])))
                    .unwrap();
            pd.transport().feed(&challenge);
            assert!(poll_once_with_test_rng(&mut pd).unwrap());
            let reply = pd.transport().take_outgoing();
            assert_eq!(
                ParsedPacket::parse(&reply).unwrap().0.code,
                ReplyCode::CCrypt.as_byte()
            );
        }
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_session_timeout_can_be_disabled_and_reenabled() {
        let (mut pd, acu) = secure_pd_with_acu(AlwaysAck);
        pd.secure_timeout_ms = 0;
        let clock = pd.clock.clone();
        clock.set(60_000);
        let (_, reply) =
            exchange_secure_command(&mut pd, acu, 3, &Command::Poll(crate::command::Poll));
        assert!(matches!(reply, Reply::Ack(_)));

        clock.set(60_200);
        pd.secure_timeout_ms = 250;
        clock.set(60_249);
        assert!(!pd.poll_once().unwrap());
        assert!(pd.is_secure());
        clock.set(60_250);
        assert!(!pd.poll_once().unwrap());
        assert!(!pd.is_secure());

        // Enabling/reconfiguring secure-channel keys preserves the chosen policy.
        let pd = pd.with_secure_channel(secure_config(), FixedPdKeys::both());
        assert_eq!(pd.secure_timeout_ms, 250);
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_session_rejects_plaintext_command_without_dispatch() {
        let called = Rc::new(Cell::new(false));
        let (mut pd, _acu) = secure_pd_with_acu(RecordingHandler {
            called: called.clone(),
        });
        let plaintext_poll = PacketBuilder::plain(
            Address::pd(0x05).unwrap(),
            ControlByte::new(Sqn::new(3).unwrap(), CtrlFlags::USE_CRC),
            CommandCode::Poll.as_byte(),
            Vec::new(),
        )
        .encode()
        .unwrap();
        pd.transport().feed(&plaintext_poll);

        let err = poll_once_with_test_rng(&mut pd).unwrap_err();
        assert!(matches!(
            err,
            Error::SecureSession(crate::error::SecureSessionError::NotSecure)
        ));
        assert!(!called.get());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn secure_session_rejects_reply_direction_scb_without_dispatch() {
        let called = Rc::new(Cell::new(false));
        let (mut pd, mut acu) = secure_pd_with_acu(RecordingHandler {
            called: called.clone(),
        });
        let wrong_direction_poll = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(3).unwrap(),
            Direction::PdToAcu,
            false,
            CommandCode::Poll.as_byte(),
            &[],
        )
        .unwrap();
        pd.transport().feed(&wrong_direction_poll);

        let err = poll_once_with_test_rng(&mut pd).unwrap_err();
        assert!(matches!(
            err,
            Error::SecureSession(crate::error::SecureSessionError::NotSecure)
        ));
        assert!(!called.get());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn install_mode_limits_secure_commands_until_keyset() {
        let state = Rc::new(RefCell::new(InstallModeState::default()));
        let keys = InstallModeKeys {
            state: state.clone(),
        };
        let (mut pd, acu) = secure_pd_with_acu_key(
            InstallModeHandler::new(state.clone()),
            keys,
            PdSecureKey::ScbkD,
            SCBK_D,
        );

        let (acu, reply) =
            exchange_secure_command(&mut pd, acu, 3, &Command::Poll(crate::command::Poll));
        assert!(matches!(
            reply,
            Reply::Nak(Nak {
                error: NakErrorCode::UnableToProcessCommandRecord,
                ..
            })
        ));
        assert!(state.borrow().install_mode);

        let (_acu, reply) = exchange_secure_command(
            &mut pd,
            acu,
            0,
            &Command::ComSet(ComSet {
                address: 0x05,
                baud: 9600,
            }),
        );
        assert!(matches!(reply, Reply::Ack(_)));
        assert!(state.borrow().install_mode);
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn keyset_requires_authentication_before_and_during_handshake() {
        for restart in [false, true] {
            let state = Rc::new(RefCell::new(InstallModeState {
                install_mode: false,
                scbk: Some(TEST_SCBK),
            }));
            let handler = InstallModeHandler {
                state: state.clone(),
            };
            let mut pd = if restart {
                let (mut pd, _) = secure_pd_with_acu(handler);
                let challenge = secure_command_packet(
                    2,
                    ScsType::Scs11,
                    &Command::Chlng(Chlng::new([0x99; 8])),
                )
                .unwrap();
                pd.transport().feed(&challenge);
                assert!(poll_once_with_test_rng(&mut pd).unwrap());
                pd.transport().take_outgoing();
                pd
            } else {
                Pd::new(VecTransport::new(), MockClock::new(), 0x05, handler)
                    .with_secure_channel(secure_config(), FixedPdKeys::both())
            };

            let keyset = Command::KeySet(KeySet::scbk([0x66; 16]));
            let request = PacketBuilder::plain(
                Address::pd(0x05).unwrap(),
                ControlByte::new(Sqn::new(3).unwrap(), CtrlFlags::USE_CRC),
                keyset.code().as_byte(),
                keyset.encode_data().unwrap(),
            )
            .encode()
            .unwrap();
            pd.transport().feed(&request);
            assert!(matches!(
                pd.poll_once(),
                Err(Error::SecureSession(
                    crate::error::SecureSessionError::NotSecure
                ))
            ));
            assert_eq!(state.borrow().scbk, Some(TEST_SCBK));
            assert!(pd.transport().take_outgoing().is_empty());
        }
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn keyset_installs_scbk_and_exits_install_mode() {
        let installed_scbk = [0x5Au8; 16];
        let state = Rc::new(RefCell::new(InstallModeState::default()));
        let keys = InstallModeKeys {
            state: state.clone(),
        };
        let (mut pd, acu) = secure_pd_with_acu_key(
            InstallModeHandler::new(state.clone()),
            keys,
            PdSecureKey::ScbkD,
            SCBK_D,
        );

        let (_acu, reply) = exchange_secure_command(
            &mut pd,
            acu,
            3,
            &Command::KeySet(KeySet::scbk(installed_scbk)),
        );
        assert!(matches!(reply, Reply::Ack(_)));
        assert_eq!(state.borrow().scbk, Some(installed_scbk));
        assert!(!state.borrow().install_mode);

        let denied_scbk_d = secure_command_packet_with_key(
            0,
            ScsType::Scs11,
            PdSecureKey::ScbkD,
            &Command::Chlng(Chlng::new([0xC2; 8])),
        )
        .unwrap();
        pd.transport().feed(&denied_scbk_d);
        let err = poll_once_with_test_rng(&mut pd).unwrap_err();
        assert!(matches!(
            err,
            Error::SecureSession(crate::error::SecureSessionError::KeyUnavailable)
        ));
        assert!(pd.transport().outgoing.is_empty());

        let rnd_a = [0xC3; 8];
        let acu = Session::<Disconnected>::new(installed_scbk).challenge(rnd_a);
        let chlng = secure_command_packet_with_key(
            0,
            ScsType::Scs11,
            PdSecureKey::Scbk,
            &Command::Chlng(Chlng::new(rnd_a)),
        )
        .unwrap();
        pd.transport().feed(&chlng);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let ccrypt_reply: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_ccrypt, _) = ParsedPacket::parse(&ccrypt_reply).unwrap();
        assert_eq!(parsed_ccrypt.scb.unwrap().data, &[1]);
        let ccrypt = CCrypt::decode(parsed_ccrypt.data).unwrap();
        let acu = acu.receive_ccrypt(&ccrypt).unwrap();

        let scrypt = secure_command_packet_with_key(
            1,
            ScsType::Scs13,
            PdSecureKey::Scbk,
            &Command::SCrypt(SCrypt::new(acu.server_cryptogram())),
        )
        .unwrap();
        pd.transport().feed(&scrypt);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let rmac_reply: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed_rmac, _) = ParsedPacket::parse(&rmac_reply).unwrap();
        assert_eq!(parsed_rmac.scb.unwrap().data, &[1]);
        let rmac = RMacI::decode(parsed_rmac.data).unwrap();
        assert_eq!(rmac.r_mac_i, acu.initial_rmac());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn unsolicited_scs13_does_not_dispatch_to_handler() {
        let called = Rc::new(Cell::new(false));
        let mut transport = VecTransport::new();
        let scrypt =
            secure_command_packet(1, ScsType::Scs13, &Command::SCrypt(SCrypt::new([0x55; 16])))
                .unwrap();
        transport.feed(&scrypt);
        let mut pd = Pd::new(
            transport,
            MockClock::new(),
            0x05,
            RecordingHandler {
                called: called.clone(),
            },
        )
        .with_secure_channel(secure_config(), FixedPdKeys::both());

        let err = poll_once_with_test_rng(&mut pd).unwrap_err();
        assert!(matches!(
            err,
            Error::SecureSession(crate::error::SecureSessionError::BadTransition)
        ));
        assert!(!called.get());
        assert!(pd.transport().outgoing.is_empty());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn unsolicited_scs17_when_not_secure_does_not_dispatch_to_handler() {
        let called = Rc::new(Cell::new(false));
        let mut transport = VecTransport::new();
        let frame = PacketBuilder {
            addr: Address::pd(0x05).unwrap(),
            ctrl: ControlByte::new(
                Sqn::new(1).unwrap(),
                CtrlFlags::USE_CRC | CtrlFlags::HAS_SCB,
            ),
            scb: Some(Scb::new(ScsType::Scs17, [])),
            code: CommandCode::Id.as_byte(),
            data: alloc::vec![0xAA; 16],
        }
        .encode_with_mac(|_| [0x11; crate::packet::MAC_LEN])
        .unwrap();
        transport.feed(&frame);
        let mut pd = Pd::new(
            transport,
            MockClock::new(),
            0x05,
            RecordingHandler {
                called: called.clone(),
            },
        )
        .with_secure_channel(secure_config(), FixedPdKeys::both());

        let err = poll_once_with_test_rng(&mut pd).unwrap_err();
        assert!(matches!(err, Error::BadSecurityBlock(0x17)));
        assert!(!called.get());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn fresh_scs11_with_same_sqn_restarts_handshake_when_already_secure() {
        let (mut pd, acu) = secure_pd_with_acu(AlwaysAck);
        // Perform a secure command at SQN=0 so last_sqn becomes Some(0).
        let (_acu, reply) =
            exchange_secure_command(&mut pd, acu, 0, &Command::Poll(crate::command::Poll));
        assert!(matches!(reply, Reply::Ack(_)));

        // ACU resets and sends a fresh SCS_11 at SQN=0.
        let fresh_chlng = secure_command_packet_with_key(
            0,
            ScsType::Scs11,
            PdSecureKey::Scbk,
            &Command::Chlng(Chlng::new([0x77; 8])),
        )
        .unwrap();
        pd.transport().feed(&fresh_chlng);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());

        let reply_bytes: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed, _) = ParsedPacket::parse(&reply_bytes).unwrap();
        assert_eq!(parsed.scb.unwrap().ty, ScsType::Scs12);
        assert_eq!(parsed.code, ReplyCode::CCrypt.as_byte());
        assert!(!pd.is_secure());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn bad_mac_clears_reply_cache_so_next_same_sqn_does_not_replay_stale_reply() {
        let (mut pd, mut acu) = secure_pd_with_acu(AlwaysAck);
        let secure_poll = seal(
            &mut acu,
            Address::pd(0x05).unwrap(),
            Sqn::new(3).unwrap(),
            Direction::AcuToPd,
            false,
            CommandCode::Poll.as_byte(),
            &[],
        )
        .unwrap();
        pd.transport().feed(&secure_poll);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        pd.transport().outgoing.clear();

        // Tampered frame at SQN=1 breaks the session.
        let bad_frame = PacketBuilder {
            addr: Address::pd(0x05).unwrap(),
            ctrl: ControlByte::new(
                Sqn::new(1).unwrap(),
                CtrlFlags::USE_CRC | CtrlFlags::HAS_SCB,
            ),
            scb: Some(Scb::new(ScsType::Scs15, [])),
            code: CommandCode::Poll.as_byte(),
            data: Vec::new(),
        }
        .encode_with_mac(|_| [0x00; crate::packet::MAC_LEN])
        .unwrap();
        pd.transport().feed(&bad_frame);
        assert!(poll_once_with_test_rng(&mut pd).is_err());
        assert!(!pd.is_secure());

        // Sending a plaintext POLL with the previously cached SQN=3 must not
        // replay the old SCS_16 reply.
        let plain_poll = PacketBuilder::plain(
            Address::pd(0x05).unwrap(),
            ControlByte::new(Sqn::new(3).unwrap(), CtrlFlags::USE_CRC),
            CommandCode::Poll.as_byte(),
            Vec::new(),
        )
        .encode()
        .unwrap();
        pd.transport().feed(&plain_poll);
        assert!(poll_once_with_test_rng(&mut pd).unwrap());
        let reply_bytes: Vec<u8> = pd.transport().outgoing.drain(..).collect();
        let (parsed, _) = ParsedPacket::parse(&reply_bytes).unwrap();
        assert!(parsed.scb.is_none());
        assert_eq!(parsed.code, ReplyCode::Ack.as_byte());
    }

    #[cfg(feature = "secure-channel")]
    #[test]
    fn pd_ignores_reply_frames_and_rejects_broadcast_secure_handshake() {
        let mut transport = VecTransport::new();
        // Echoed reply addressed with REPLY_FLAG (0x85) must be ignored.
        let echoed_reply = PacketBuilder::plain(
            Address::reply(0x05).unwrap(),
            ControlByte::new(Sqn::new(1).unwrap(), CtrlFlags::USE_CRC),
            ReplyCode::Ack.as_byte(),
            Vec::new(),
        )
        .encode()
        .unwrap();
        transport.feed(&echoed_reply);
        let mut pd = Pd::new(transport, MockClock::new(), 0x05, AlwaysAck)
            .with_secure_channel(secure_config(), FixedPdKeys::both());
        assert!(!poll_once_with_test_rng(&mut pd).unwrap());
        assert!(pd.transport().outgoing.is_empty());

        // Broadcast SCS_11 must be rejected.
        let broadcast_chlng = PacketBuilder {
            addr: Address::pd(crate::BROADCAST_ADDR).unwrap(),
            ctrl: ControlByte::new(
                Sqn::new(0).unwrap(),
                CtrlFlags::USE_CRC | CtrlFlags::HAS_SCB,
            ),
            scb: Some(Scb::new(ScsType::Scs11, [0])),
            code: CommandCode::Chlng.as_byte(),
            data: Chlng::new([0xA1; 8]).encode().unwrap(),
        }
        .encode()
        .unwrap();
        pd.transport().feed(&broadcast_chlng);
        let err = poll_once_with_test_rng(&mut pd).unwrap_err();
        assert!(matches!(err, Error::BadAddress(crate::BROADCAST_ADDR)));
    }
}
